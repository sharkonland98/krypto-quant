// Writes site/third-party-licenses.txt: the license of every runtime dependency bundled into
// site/kq.js, as their MIT licenses require. Runs as part of `npm run build`.
import fs from "node:fs";

const root = new URL("../", import.meta.url);
const pkg = JSON.parse(fs.readFileSync(new URL("package.json", root), "utf8"));
const parts = [
  "Krypto Quant bundles the following open-source libraries into kq.js.",
  "Krypto Quant's own code is MIT-licensed: https://github.com/sharkonland98/krypto-quant/blob/main/LICENSE",
];
for (const name of Object.keys(pkg.dependencies).sort()) {
  const dir = new URL(`node_modules/${name}/`, root);
  const meta = JSON.parse(fs.readFileSync(new URL("package.json", dir), "utf8"));
  const file = fs.readdirSync(dir).find((f) => /^(licen[cs]e|copying)/i.test(f));
  if (!file) throw new Error(`${name} has no license file: check its license before bundling it`);
  parts.push(`${"=".repeat(72)}\n${name} ${meta.version} (${meta.license})\n${meta.homepage || ""}\n${"=".repeat(72)}\n\n` +
    fs.readFileSync(new URL(file, dir), "utf8").trim());
}
fs.writeFileSync(new URL("site/third-party-licenses.txt", root), parts.join("\n\n") + "\n");
console.log(`site/third-party-licenses.txt: ${Object.keys(pkg.dependencies).length} libraries`);
