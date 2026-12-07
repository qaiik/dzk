const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const dzk = require("./dist/bundle.cjs.cjs");
const { utf8 } = dzk.util;

// Helper: sender wraps a 16 KiB frame into an encrypted OgPa packet using recipient's ML-KEM-768 key
function sealFrameForRecipient(frame, recipientPublicKey) {
  const { ciphertext, sharedSecret } = dzk.kx.encapsulate(recipientPublicKey);
  return dzk.packets.createOutgoingPacket({
    nonceBuf: new Uint8Array(24),
    messagePlaintext: frame,
    messageKey: sharedSecret,
    pqKemCiphertext: ciphertext,
  });
}

// Helper: receiver decrypts a single OgPa packet back to its 16 KiB frame
function openPacket(packet, recipientSecretKey) {
  const pqKemCiphertext = dzk.packets.extractPqKemCiphertext(packet);
  const messageKey = dzk.kx.decapsulate(pqKemCiphertext, recipientSecretKey);

  const { messagePlaintext } = dzk.packets.readIncomingPacket({
    packet,
    messageKey,
  });

  return messagePlaintext;
}

// ============================================================================
// 0. IDENTITY SETUP: Alice, Bob, Charlie, and Eve
// ============================================================================
const alicePerm = dzk.kx.generatePair();
const bobPerm = dzk.kx.generatePair();
const charliePerm = dzk.kx.generatePair();
const evePerm = dzk.kx.generatePair();

// ============================================================================
// 1. DM INVITE HANDSHAKE (Offer -> Accept -> deriveConvoId)
// ============================================================================
const aliceEph = dzk.kx.generatePair();
const offer = dzk.framing.craftDmInvite({
  stage: dzk.framing.DmInviteStage.Offer,
  ephemeralPk: aliceEph.publicKey,
});

// Alice seals Offer to Bob's permanent ML-KEM-768 public key
const offerPacket = sealFrameForRecipient(offer.frame, bobPerm.publicKey);
const decodedOffer = dzk.framing.decodeDmInviteFrame(openPacket(offerPacket, bobPerm.secretKey));

assert.equal(decodedOffer.stage, dzk.framing.DmInviteStage.Offer);
assert.deepEqual(decodedOffer.inviteId, offer.inviteId);
assert.deepEqual(decodedOffer.ephemeralPk, aliceEph.publicKey);

// Bob generates his ephemeral keypair, derives convoId, and sends Accept back to Alice's ephemeral key
const bobEph = dzk.kx.generatePair();
const bobDmConvoId = dzk.framing.deriveConvoId([decodedOffer.ephemeralPk, bobEph.publicKey]);

const accept = dzk.framing.craftDmInvite({
  stage: dzk.framing.DmInviteStage.Accept,
  ephemeralPk: bobEph.publicKey,
  inviteId: decodedOffer.inviteId,
});

const acceptPacket = sealFrameForRecipient(accept.frame, decodedOffer.ephemeralPk);
const decodedAccept = dzk.framing.decodeDmInviteFrame(openPacket(acceptPacket, aliceEph.secretKey));

assert.equal(decodedAccept.stage, dzk.framing.DmInviteStage.Accept);
assert.deepEqual(decodedAccept.inviteId, offer.inviteId);
assert.deepEqual(decodedAccept.ephemeralPk, bobEph.publicKey);

const aliceDmConvoId = dzk.framing.deriveConvoId([aliceEph.publicKey, decodedAccept.ephemeralPk]);
assert.deepEqual(aliceDmConvoId, bobDmConvoId);

console.log("1. DmInvite Offer/Accept complete & convoId matched! Length:", aliceDmConvoId.byteLength);

// ============================================================================
// 2. GROUP CREATION: Alice invites Bob, Charlie, and Eve to "Core Collective"
// ============================================================================
const groupTitle = "Core Collective";
const initialGroup = dzk.framing.craftGroupInvite({
  title: groupTitle,
});

assert.equal(initialGroup.groupKey.byteLength, 32);
assert.equal(initialGroup.convoId.byteLength, 32);

// Alice seals the identical GroupInvite frame individually to Bob, Charlie, and Eve
const bobGroupPacket = sealFrameForRecipient(initialGroup.frame, bobPerm.publicKey);
const charlieGroupPacket = sealFrameForRecipient(initialGroup.frame, charliePerm.publicKey);
const eveGroupPacket = sealFrameForRecipient(initialGroup.frame, evePerm.publicKey);

const bobDecodedGroup = dzk.framing.decodeGroupInviteFrame(openPacket(bobGroupPacket, bobPerm.secretKey));
const charlieDecodedGroup = dzk.framing.decodeGroupInviteFrame(openPacket(charlieGroupPacket, charliePerm.secretKey));
const eveDecodedGroup = dzk.framing.decodeGroupInviteFrame(openPacket(eveGroupPacket, evePerm.secretKey));

for (const memberView of [bobDecodedGroup, charlieDecodedGroup, eveDecodedGroup]) {
  assert.equal(memberView.isVerified, true);
  assert.equal(memberView.isRotation, false);
  assert.equal(memberView.title, groupTitle);
  assert.deepEqual(memberView.groupKey, initialGroup.groupKey);
  assert.deepEqual(memberView.convoId, initialGroup.convoId);
}

console.log("2. GroupInvite created & verified by all 3 members:", bobDecodedGroup.title);

// ============================================================================
// 3. SYMMETRIC GROUP MESSAGE: One single OgPa packet encrypted with groupKey
// ============================================================================
const groupText = "Welcome to the collective!";
const groupMsg = dzk.framing.craftPushMsg({
  isGroup: true,
  isReply: false,
  convoId: initialGroup.convoId,
  content: utf8(groupText),
});

// Encrypt the single frame once with the shared 32-byte groupKey (using empty pqKemCiphertext for symmetric group mode)
const sharedGroupPacket = dzk.packets.createOutgoingPacket({
  nonceBuf: new Uint8Array(24),
  messagePlaintext: groupMsg.frames[0],
  messageKey: initialGroup.groupKey,
  pqKemCiphertext: new Uint8Array(1088),
});

// Bob, Charlie, and Eve all decrypt the exact same packet using their copy of groupKey
for (const memberGroupKey of [bobDecodedGroup.groupKey, charlieDecodedGroup.groupKey, eveDecodedGroup.groupKey]) {
  const { messagePlaintext } = dzk.packets.readIncomingPacket({
    packet: sharedGroupPacket,
    messageKey: memberGroupKey,
  });
  const decoded = dzk.framing.decodePushMsgFrame(messagePlaintext);
  const assembled = dzk.framing.assemblePushMsg([decoded]);
  assert.equal(assembled.isGroup, true);
  assert.equal(new TextDecoder().decode(assembled.content), groupText);
}

console.log("3. Symmetric group PushMsg decrypted by all members from 1 packet!");

// ============================================================================
// 4. KICK EVE & KEY ROTATION: Alice rotates groupKey and excludes Eve
// ============================================================================
const rotatedGroup = dzk.framing.craftGroupInvite({
  title: groupTitle,
  previousConvoId: initialGroup.convoId,
});

assert.notDeepEqual(rotatedGroup.groupKey, initialGroup.groupKey);
assert.notDeepEqual(rotatedGroup.convoId, initialGroup.convoId);

// Alice sends the rotated GroupInvite ONLY to Bob and Charlie (Eve gets nothing)
const bobRotatedPacket = sealFrameForRecipient(rotatedGroup.frame, bobPerm.publicKey);
const charlieRotatedPacket = sealFrameForRecipient(rotatedGroup.frame, charliePerm.publicKey);

const bobRotated = dzk.framing.decodeGroupInviteFrame(openPacket(bobRotatedPacket, bobPerm.secretKey));
const charlieRotated = dzk.framing.decodeGroupInviteFrame(openPacket(charlieRotatedPacket, charliePerm.secretKey));

for (const remainingMember of [bobRotated, charlieRotated]) {
  assert.equal(remainingMember.isVerified, true);
  assert.equal(remainingMember.isRotation, true);
  assert.deepEqual(remainingMember.previousConvoId, initialGroup.convoId);
  assert.deepEqual(remainingMember.convoId, rotatedGroup.convoId);
  assert.deepEqual(remainingMember.groupKey, rotatedGroup.groupKey);
}

// Alice sends a secret post-kick message encrypted under rotatedGroup.groupKey
const secretAfterKick = "Eve has been removed.";
const postKickMsg = dzk.framing.craftPushMsg({
  isGroup: true,
  isReply: false,
  convoId: rotatedGroup.convoId,
  content: utf8(secretAfterKick),
});

const postKickPacket = dzk.packets.createOutgoingPacket({
  nonceBuf: new Uint8Array(24),
  messagePlaintext: postKickMsg.frames[0],
  messageKey: rotatedGroup.groupKey,
  pqKemCiphertext: new Uint8Array(1088),
});

// Bob & Charlie read it cleanly
const { messagePlaintext: bobPostKickPlain } = dzk.packets.readIncomingPacket({
  packet: postKickPacket,
  messageKey: bobRotated.groupKey,
});
assert.equal(
  new TextDecoder().decode(dzk.framing.assemblePushMsg([dzk.framing.decodePushMsgFrame(bobPostKickPlain)]).content),
  secretAfterKick
);

// Eve tries to decrypt with her old groupKey -> Poly1305 AEAD rejects immediately!
assert.throws(() => {
  dzk.packets.readIncomingPacket({
    packet: postKickPacket,
    messageKey: eveDecodedGroup.groupKey,
  });
});

console.log("4. Member kick & GroupInvite key rotation verified! Kicked member locked out.");
