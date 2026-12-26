#include <cstdio>
extern int total;
int add(int x);
void checkpoint() {}
int main() {
  printf("before: %d\n", add(5));
  checkpoint();
  printf("after: %d total=%d\n", add(5), total);
  return 0;
}
