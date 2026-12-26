#include <cstdio>
int push(int x);
int report();
void checkpoint() {}
int main() {
  push(1);
  push(2);
  printf("before: %d\n", report());
  checkpoint();
  int local = push(3);
  printf("after: %d local=%d\n", report(), local);
  return 0;
}
