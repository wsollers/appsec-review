// The prototype of this function is on a later line of another file.
template <typename T>
void Box<T>::put(const T &value, int where) {
    rows[where] = value;
}
