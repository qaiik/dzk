const esbuild = require("esbuild");
const path = require("path");
const fs = require("fs");

const entry = path.join(__dirname, '../src/index.ts');

function countNonCommentLines(code) {
  return code
    .split('\n')
    .filter(line => !line.trim().startsWith('//'))
    .length;
}

function totalLinesPlugin() {
  let totalLines = 0;
  return {
    name: 'total-lines',
    setup(build) {
      build.onLoad({ filter: /.*/ }, async (args) => {
        const contents = await fs.promises.readFile(args.path, 'utf8');
        totalLines += countNonCommentLines(contents);
        return { contents, loader: 'default' };
      });

      build.onEnd(async () => {
        const outfile = build.initialOptions.outfile;
        if (!outfile) return;

        const existing = await fs.promises.readFile(outfile, 'utf8');
        const comment = `/*total_source_lines: ${totalLines}*/`;
        await fs.promises.writeFile(outfile, comment + existing, 'utf8');
      });
    }
  };
}

esbuild.build({
  entryPoints: [entry],
  bundle: true,
  minify: true,
  format: 'esm',
  outfile: 'dist/bundle.esm.js',
  target: ['esnext'],
  sourcemap: false,
  platform: 'node',
  legalComments: 'none',
  plugins: [totalLinesPlugin()]
}).then(() => {
  console.log('completed build esm');
}).catch((err) => {
  console.error(err);
  process.exit(1);
});

esbuild.build({
  entryPoints: [entry],
  bundle: true,
  minify: true,
  format: 'cjs',
  globalName: 'ssa',
  outfile: 'dist/bundle.cjs.cjs',
  target: ['esnext'],
  sourcemap: false,
  platform: 'node',
  legalComments: 'none',
  plugins: [totalLinesPlugin()]
}).then(() => {
  console.log('completed build cjs');
}).catch((err) => {
  console.error(err);
  process.exit(1);
});