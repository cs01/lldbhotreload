#include <string>
template <class T> T twice(T x) { return x + x; } // EDIT1
template <class T> struct Box {
  T v;
  T get() const { return v; } // EDIT2
};
int useInt(int x) { return twice(x); }
double useDouble(double x) { return twice(x); }
std::string useString(const std::string &s) { return twice(s); }
int useBox(int x) { return Box<int>{x}.get(); }
