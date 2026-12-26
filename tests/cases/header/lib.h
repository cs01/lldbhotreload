#pragma once
struct Meter {
  int v;
  int twice() const { return v * 2; } // EDIT1
};
template <class T> T bump(T x) { return x + 1; } // EDIT2
