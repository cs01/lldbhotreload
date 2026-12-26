#include <cstdio>
int measure(int x);
void checkpoint() {}
int main() {
  printf("before: %d\n", measure(10));
  checkpoint();
  printf("after: %d\n", measure(10));
  return 0;
}
