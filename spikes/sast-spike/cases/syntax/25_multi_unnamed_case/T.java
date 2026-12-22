class T { record A(int v) {} record B(int v) {} static int f(Object o) { return switch (o) { case A(_), B(_) -> 1; default -> 0; }; } }
