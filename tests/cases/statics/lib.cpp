int total = 0;
static int weight(int x) { return x; } // EDIT1
namespace {
int bonus() { return 1; } // EDIT2
}
int add(int x) {
  total += weight(x) + bonus();
  return total; // EDIT3
}
