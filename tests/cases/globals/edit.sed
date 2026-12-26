s|^int push(int x) {$|static int fresh = 40;\nint push(int x) {|
s|  return 0; // EDIT1|  return local + fresh++;|
