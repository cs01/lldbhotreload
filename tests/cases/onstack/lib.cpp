#include <cstdio>
void checkpoint();
void outer(int round) {
  if (round == 0) checkpoint();
  printf("outer old %d\n", round); // EDIT1
}
