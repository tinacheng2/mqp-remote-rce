
// Stress test for the CFG -> syscall-policy -> bitmap pipeline.
// Uses only temporary files and deletes them after the demonstration.
// Deliberately includes calls that may be absent from mapping-2.json.

const fs = require("fs");
const os = require("os");
const path = require("path");

function inspectFile(filename, verbose) {
    if (!fs.existsSync(filename)) {
        return -1;
    }

    // Two nested Node.js API calls in the same source expression.
    const data = fs.readFileSync(fs.realpathSync(filename), "utf8");

    if (verbose && data.length > 0) {
        const info = fs.statSync(filename);
        console.log("File size:", info.size);
    } else {
        console.log("File is empty or verbose mode is off");
    }

    return data.length;
}

function inspectDirectory(directory, limit) {
    process.stderr.write("DFA_BEGIN:11\n")
    const entries = fs.readdirSync(directory);
    process.stderr.write("DFA_END:11\n")
    
    let total = 0;

    for (let i = 0; i < entries.length && i < limit; i++) {
        const fullPath = path.join(directory, entries[i]);

        if (fs.statSync(fullPath).isFile()) {
            total += fs.readFileSync(fullPath, "utf8").length;
        } else {
            process.stderr.write("DFA_BEGIN:15\n")
            total += fs.readdirSync(fullPath).length;
            process.stderr.write("DFA_END:15\n")
        }
    }

    return total;
}

function chooseOperation(directory, mode) {
    let result = 0;

    try {
        if (mode === "file") {
            result = inspectFile(path.join(directory, "alpha.txt"), true);
        } else if (mode === "directory") {
            result = inspectDirectory(directory, 5);
        } else {
            result = fs.accessSync(directory);
        }
    } catch (error) {
        console.log("Operation failed:", error.message);
        return -1;
    }

    return result;
}

function asyncProbe(directory) {
    // This callback is intentionally included to demonstrate a CURRENT
    // limitation: callback execution and event-loop context are not modeled.
    fs.readdir(directory, function (error, entries) {
        if (error) {
            console.log("Async error:", error.message);
            return;
        }
        console.log("Async entries:", entries.length);
    });
}

function main() {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "dfa-stress-"));
    const file = path.join(directory, "alpha.txt");

    try {
        fs.writeFileSync(file, "Node.js DFA testing\n", "utf8");
        fs.mkdirSync(path.join(directory, "subdir1"))
        fs.mkdirSync(path.join(directory, "subdir2"))
        console.log("File mode:", chooseOperation(directory, "file"));
        console.log("Directory mode:", chooseOperation(directory, "directory"));
        console.log("Fallback mode:", chooseOperation(directory, "other"));
        asyncProbe(".");
    } finally {
        // Async probing targets the working directory, so cleanup does
        // not interfere with the pending callback.
        fs.unlinkSync(file);
        fs.rmdirSync(path.join(directory, "subdir1"));
        fs.rmdirSync(path.join(directory, "subdir2")); 
        fs.rmdirSync(directory);
    }
}

main();
