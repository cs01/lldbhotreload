#include "lib.h"
#include <cstdio>
void checkpoint() {}
static void show(const char *when, const Shape &s) {
  printf("%s: %d %s %s %d %d\n", when, s.area(), s.name(7).c_str(), s.name(std::string("p")).c_str(), Shape::count(), geo::scale(3));
}
int main() {
  Square sq;
  show("before", sq);
  checkpoint();
  show("after", sq);
  return 0;
}
