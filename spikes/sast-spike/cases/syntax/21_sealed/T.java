class T { sealed interface S permits A, B {} record A() implements S {} static non-sealed class B implements S {} }
