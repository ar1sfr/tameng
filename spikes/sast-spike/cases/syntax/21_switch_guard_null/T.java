class T { static String f(Object o) { return switch (o) { case null -> "n"; case String s when s.length() > 3 -> s; case Integer i -> "i"; default -> "d"; }; } }
