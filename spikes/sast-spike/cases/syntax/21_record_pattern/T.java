class T { record P(int x, int y) {} static int f(Object o) { if (o instanceof P(int x, var y)) { return x + y; } return 0; } }
