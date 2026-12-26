#include <string>
#include <vector>
std::vector<int> items;
int plain = 0;
static int hidden = 0;
static std::string tag = "t";
int push(int x) {
  static int local = 0;
  items.push_back(x);
  plain++;
  hidden++;
  local++;
  tag += "x";
  return 0; // EDIT1
}
int report() { return (int)items.size() * 1000 + plain * 100 + hidden * 10; }
const char *tagText() { return tag.c_str(); }
