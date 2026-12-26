#include <cstdio>
int bump();
void checkpoint() {}
int main() {
  printf("before: %d\n", bump());
  checkpoint();
  printf("after: %d\n", bump());
  return 0;
}
