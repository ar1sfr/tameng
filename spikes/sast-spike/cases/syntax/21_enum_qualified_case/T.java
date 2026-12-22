class T { enum E { A, B } static int f(Object o) { return switch (o) { case E.A -> 1; default -> 0; }; } }
