#include <cstdio>
#include <string>
#include <vector>
int g_calls = 0;
int helper(int x) { return x; }
int addOne(const int number);
std::string label(const std::vector<int> &v, const char *sep);
void checkpoint() {}
void checkpoint2() {}
int main() {
  printf("before: %d %s\n", addOne(0), label({1, 2}, ",").c_str());
  checkpoint();
  printf("after: %d %s calls=%d\n", addOne(0), label({1, 2}, ",").c_str(), g_calls);
  checkpoint2();
  printf("third: %d %s\n", addOne(0), label({1, 2}, ",").c_str());
  return 0;
}
