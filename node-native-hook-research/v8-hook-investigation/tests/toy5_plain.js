function f(x) { print(x); return x + 1; }
// %PrepareFunctionForOptimization(f);
f(1); f(2);
print("--- optimized ---");
// %OptimizeFunctionOnNextCall(f);
f(3); f(4);
print("--- done ---");
