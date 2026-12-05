import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";

const packages = JSON.parse(readFileSync(process.argv[2], "utf8"));
assert.equal(packages.length, 1);
const [pack] = packages;
assert.equal(pack.name, "@zainriazdev/zpatch");
assert.match(pack.filename, /^zainriazdev-zpatch-[0-9]+\.[0-9]+\.[0-9]+\.tgz$/);
const packageFiles = pack.files.map(({ path }) => path).sort();
assert.deepEqual(packageFiles, ["README.md", "build/zpatch.js", "package.json"]);
console.log(`npm manifest verified: ${packageFiles.join(", ")}`);
