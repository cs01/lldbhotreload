Variables that already exist keep their storage across a reload: the vector
still has its items, the statics and the function's static keep their values,
and the string is not constructed again. A static added by the edit starts
from its initializer. expect.Darwin.txt pins macOS, where data is not kept yet.
