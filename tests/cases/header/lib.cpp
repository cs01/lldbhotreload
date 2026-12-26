#include "lib.h"
int measure(int x) { return Meter{x}.twice() + bump(x); }
