print("main start");
const w = new Worker(function() {
    print("worker 1");
    print("worker 2");
    postMessage(done);
}, {type: 'function'});
w.getMessage();
w.terminate();
print("main end");