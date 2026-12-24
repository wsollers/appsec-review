extern const int scale[4];

int last_byte(const unsigned char *data, unsigned size)
{
  return size ? data[size - 1] : -1;
}

int scaled(int value, unsigned index)
{
  return value / scale[index & 3];
}
