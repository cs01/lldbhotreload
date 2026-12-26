#include <cstdio>
int push(int x);
int report();
const char *tagText();
// Another file's static with the same name: the reload must not pick this one.
static int hidden = 7;
void checkpoint() {}
void checkpoint2() {}
int main() {
  push(1);
  push(2);
  printf("before: %d %s\n", report(), tagText());
  checkpoint();
  int result = push(3);
  printf("after: %d %s result=%d other=%d\n", report(), tagText(), result, hidden);
  checkpoint2();
  result = push(4);
  printf("third: %d %s result=%d\n", report(), tagText(), result);
  return 0;
}
