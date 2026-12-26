static int slots[2] = {5, 6}; // EDIT1
static int count = 0;
int bump() {
  count++;
  slots[0]++;
  return slots[0] * 100 + count; // EDIT2
}
