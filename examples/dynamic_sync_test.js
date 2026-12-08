
const fs = require("node:fs");

process.stderr.write("DFA_BEGIN:readdirSync\n");

const entries = fs.readdirSync("/tmp");

process.stderr.write("DFA_END:readdirSync\n");

console.log(`Directory entries: ${entries.length}`);
