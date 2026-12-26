#include "lib.h"
int Shape::area() const { return 0; }
std::string Shape::name(int n) const { return "shape" + std::to_string(n); } // EDIT1
std::string Shape::name(const std::string &prefix) const { return prefix + "-old"; } // EDIT2
int Shape::count() { return 1; } // EDIT3
Square::Square() { side = 4; }
int Square::area() const { return side * side; } // EDIT4
namespace geo {
int scale(int x) { return x * 2; } // EDIT5
}
