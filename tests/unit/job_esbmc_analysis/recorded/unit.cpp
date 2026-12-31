class Window
{
public:
  Window() : used(0) {}

  bool push(int value)
  {
    if (used >= 4)
      return false;
    values[used] = value;
    ++used;
    return true;
  }

  int last() const
  {
    if (used == 0)
      return 0;
    return values[used - 1];
  }

  int at(unsigned index) const
  {
    return values[index];
  }

private:
  int values[4];
  unsigned used;
};

int use(Window &window)
{
  window.push(1);
  return window.last();
}
