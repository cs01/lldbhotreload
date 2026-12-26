s|static int slots\[2\] = {5, 6}; // EDIT1|static int slots[4] = {5, 6, 7, 8};|
s|return slots\[0\] \* 100 + count; // EDIT2|return slots[0] * 100 + slots[3] * 10 + count;|
