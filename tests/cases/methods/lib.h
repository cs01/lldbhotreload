#pragma once
#include <string>
struct Shape {
  virtual ~Shape() {}
  virtual int area() const;
  std::string name(int n) const;
  std::string name(const std::string &prefix) const;
  static int count();
  int side = 3;
};
struct Square : Shape {
  Square();
  int area() const override;
};
namespace geo {
int scale(int x);
}
