#include <cstdio>
#include <string>
int useInt(int x);
double useDouble(double x);
std::string useString(const std::string &s);
int useBox(int x);
void checkpoint() {}
static void show(const char *when) {
  printf("%s: %d %.1f %s %d\n", when, useInt(2), useDouble(1.5), useString("ab").c_str(), useBox(5));
}
int main() {
  show("before");
  checkpoint();
  show("after");
  return 0;
}
