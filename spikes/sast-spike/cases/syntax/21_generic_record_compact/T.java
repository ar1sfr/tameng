class T { record R<X extends Comparable<X>>(X a, String... b) { R { if (a == null) throw new IllegalArgumentException(); } } }
