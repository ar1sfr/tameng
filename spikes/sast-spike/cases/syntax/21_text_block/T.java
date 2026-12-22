class T { static String f(String n) { return """
    SELECT "x" FROM t
    WHERE n = '%s' \
    """.formatted(n); } }
