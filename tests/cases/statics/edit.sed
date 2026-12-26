s|static int weight(int x) { return x; } // EDIT1|static int extra() { return 7; }\nstatic int weight(int x) { return x * 10 + extra(); }|
s|int bonus() { return 1; } // EDIT2|int bonus() { return 2; }|
