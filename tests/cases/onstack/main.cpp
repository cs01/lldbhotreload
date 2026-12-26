void outer(int round);
void checkpoint() {}
int main() {
  outer(0);
  outer(1);
  return 0;
}
