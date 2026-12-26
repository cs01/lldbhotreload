#include <string>
#include <vector>
extern int g_calls;
int helper(int x);
int addOne(const int number) {
  g_calls++;
  const int plusOne = number + 11; // EDIT: number + 1
  return helper(plusOne);
}
std::string label(const std::vector<int> &v, const char *sep) {
  std::string s;
  for (int x : v) {
    s += std::to_string(x);
    s += sep;
  }
  return s + "old"; // EDIT: "new"
}
