const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const dzk = require("./dist/bundle.cjs.cjs");
const { utf8 } = dzk.util;

// Helper: sender wraps a 16 KiB frame into an encrypted OgPa packet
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

// Helper: receiver opens PushMsg packets, decodes frames, and assembles
function receiveAndAssemblePush(packets, recipientSecretKey) {
  const decodedFrames = packets.map((packet) => {
    const plaintext = openPacket(packet, recipientSecretKey);
    return dzk.framing.decodePushMsgFrame(plaintext);
  });

  return dzk.framing.assemblePushMsg(decodedFrames);
}

// Helper: receiver opens EditMsg packets, decodes frames, and assembles against currentChainTip
function receiveAndAssembleEdit(packets, recipientSecretKey, currentChainTip) {
  const decodedFrames = packets.map((packet) => {
    const plaintext = openPacket(packet, recipientSecretKey);
    return dzk.framing.decodeEditMsgFrame(plaintext);
  });

  return dzk.framing.assembleEditMsg(decodedFrames, currentChainTip);
}

// 1. Receiver generates ML-KEM-768 keypair
const recipient = dzk.kx.generatePair();
const convoId = randomBytes(32);

// ============================================================================
// 2. CREATE: Single-frame PushMsg end-to-end test
// ============================================================================
const originalText = "hooio";
const msg = dzk.framing.craftPushMsg({
  isGroup: false,
  isReply: false,
  convoId,
  content: utf8(originalText),
});

const pushPackets = msg.frames.map((f) => sealFrameForRecipient(f, recipient.publicKey));
const pushResult = receiveAndAssemblePush(pushPackets, recipient.secretKey);

assert.equal(new TextDecoder().decode(pushResult.content), originalText);
assert.deepEqual(pushResult.convoId, new Uint8Array(convoId));
assert.deepEqual(pushResult.messageId, msg.messageId);

// Receiver initializes the message's hash-chain tip to messageId (H_16)
let receiverChainTip = pushResult.messageId;
console.log("1. PushMsg created & verified:", new TextDecoder().decode(pushResult.content));

// ============================================================================
// 3. EDIT #1: Single-frame EditMsg (reveals H_15)
// ============================================================================
const editedText1 = "hooio (edited once)";
const edit1 = dzk.framing.craftEditMsg({
  convoId,
  messageId: msg.messageId,
  secretH_0: msg.messageSecret,
  editNumber: 1,
  content: utf8(editedText1),
});

const edit1Packets = edit1.frames.map((f) => sealFrameForRecipient(f, recipient.publicKey));
const edit1Result = receiveAndAssembleEdit(edit1Packets, recipient.secretKey, receiverChainTip);

assert.equal(edit1Result.isVerified, true);
assert.equal(new TextDecoder().decode(edit1Result.content), editedText1);
assert.deepEqual(edit1Result.messageId, msg.messageId);

// Receiver advances chainTip to H_15
receiverChainTip = edit1Result.editSecret;
console.log("2. Edit #1 decrypted, assembled & verified:", new TextDecoder().decode(edit1Result.content));

// ============================================================================
// 4. REPLAY CHECK: Replaying Edit #1 against the updated chainTip must fail
// ============================================================================
const replayResult = receiveAndAssembleEdit(edit1Packets, recipient.secretKey, receiverChainTip);
assert.equal(replayResult.isVerified, false);
console.log("3. Replay of Edit #1 properly rejected (isVerified):", replayResult.isVerified);

// ============================================================================
// 5. EDIT #2: Multi-chunk EditMsg out-of-order (reveals H_14)
// ============================================================================
const editedText2 = "B".repeat(35_000); // forces 3 chunks
const edit2 = dzk.framing.craftEditMsg({
  convoId,
  messageId: msg.messageId,
  secretH_0: msg.messageSecret,
  editNumber: 2,
  content: utf8(editedText2),
});

const edit2Packets = edit2.frames.map((f) => sealFrameForRecipient(f, recipient.publicKey));
const shuffledEdit2Packets = [...edit2Packets].reverse(); // simulate out-of-order arrival
const edit2Result = receiveAndAssembleEdit(shuffledEdit2Packets, recipient.secretKey, receiverChainTip);

assert.equal(edit2Result.isVerified, true);
assert.equal(new TextDecoder().decode(edit2Result.content), editedText2);

// Receiver advances chainTip to H_14
receiverChainTip = edit2Result.editSecret;
console.log("4. Multi-chunk Edit #2 decrypted, assembled & verified! Length:", edit2Result.content.byteLength);

// ============================================================================
// 6. FORGED DELETE CHECK: Attacker guesses random 32B secretH_0
// ============================================================================
const forgedDeleteFrame = dzk.framing.craftDeleteMessage({
  convoId,
  messageId: msg.messageId,
  secretH_0: randomBytes(32),
});

const forgedPacket = sealFrameForRecipient(forgedDeleteFrame, recipient.publicKey);
const decodedForged = dzk.framing.decodeDeleteMessage(openPacket(forgedPacket, recipient.secretKey));

assert.equal(decodedForged.isVerified, false);
console.log("5. Forged DeleteMsg properly rejected (isVerified):", decodedForged.isVerified);

// ============================================================================
// 7. FINAL DELETE: Sender reveals root secretH_0 after multiple edits
// ============================================================================
const deleteFrame = dzk.framing.craftDeleteMessage({
  convoId,
  messageId: msg.messageId,
  secretH_0: msg.messageSecret,
});

const deletePacket = sealFrameForRecipient(deleteFrame, recipient.publicKey);
const decodedDelete = dzk.framing.decodeDeleteMessage(openPacket(deletePacket, recipient.secretKey));

assert.deepEqual(decodedDelete.convoId, new Uint8Array(convoId));
assert.deepEqual(decodedDelete.messageId, msg.messageId);
assert.deepEqual(decodedDelete.secretH_0, msg.messageSecret);
assert.equal(decodedDelete.isVerified, true);

console.log("6. Final DeleteMsg E2E decrypted & verified after edits:", decodedDelete.isVerified);
