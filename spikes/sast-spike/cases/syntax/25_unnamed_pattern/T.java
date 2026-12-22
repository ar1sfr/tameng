class T { record P(int x, int y) {} static int f(Object o) { return switch (o) { case P(int x, _) -> x; case String _ -> 1; default -> 0; }; } }
