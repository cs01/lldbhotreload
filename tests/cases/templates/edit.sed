s|T twice(T x) { return x + x; } // EDIT1|T twice(T x) { return x + x + x; }|
s|T get() const { return v; } // EDIT2|T get() const { return v + 1000; }|
