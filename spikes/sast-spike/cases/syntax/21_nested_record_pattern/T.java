class T { record A(int v) {} record B(A a, A b) {} static int f(Object o) { return switch (o) { case B(A(int x), A(var y)) -> x + y; default -> 0; }; } }
