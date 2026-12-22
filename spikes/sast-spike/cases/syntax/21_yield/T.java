class T { static int f(int k) { return switch (k) { case 1, 2: yield 3; default: { int q = k; yield q; } }; } }
