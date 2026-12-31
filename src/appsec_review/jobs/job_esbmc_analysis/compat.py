"""Declarations ESBMC's bundled library models lack, prepended to every translation unit.

ESBMC models the C and C++ standard libraries instead of analyzing the target's own. This header
fills gaps that stop ordinary C++11 to C++20 code from parsing. It is part of the model: its digest
is recorded with every result.
"""

import hashlib


HEADER = r'''#pragma once
#pragma clang diagnostic ignored "-Winvalid-constexpr"
#pragma clang diagnostic ignored "-Wuser-defined-literals"
#ifdef __cplusplus
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#define lower_bound appsec_esbmc_model_lower_bound
#define equal_range appsec_esbmc_model_equal_range
#include <algorithm>
#undef lower_bound
#undef equal_range
#endif
#if defined(__cplusplus) && __cplusplus >= 201103L
#define function appsec_esbmc_model_function
#include <functional>
#undef function
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/select.h>
#include <sys/socket.h>
#define _SYS_POLL_H 1
struct mmsghdr { struct msghdr msg_hdr; unsigned int msg_len; };
struct timespec;
#ifndef SO_ERROR
#define SO_ERROR 4
#endif
#ifndef SO_BROADCAST
#define SO_BROADCAST 6
#endif
#ifndef INET6_ADDRSTRLEN
#define INET6_ADDRSTRLEN 46
#endif
#ifndef IPPROTO_IPV6
#define IPPROTO_IPV6 41
#endif
#ifndef IP_TOS
#define IP_TOS 1
#endif
#ifndef IPV6_TCLASS
#define IPV6_TCLASS 67
#endif
#ifdef __cplusplus
extern "C" {
#endif
int strcasecmp(const char *, const char *);
int strncasecmp(const char *, const char *, size_t);
char *realpath(const char *, char *);
FILE *popen(const char *, const char *);
int pclose(FILE *);
int fseeko(FILE *, off_t, int);
off_t ftello(FILE *);
int recvmmsg(int, struct mmsghdr *, unsigned int, int, struct timespec *);
int sendmmsg(int, struct mmsghdr *, unsigned int, int);
#ifdef __cplusplus
}
namespace std
{
template <class I, class T>
I lower_bound(I first, I last, const T &value)
{
  while (first != last && *first < value) ++first;
  return first;
}
template <class I, class T, class C>
I lower_bound(I first, I last, const T &value, C before)
{
  while (first != last && before(*first, value)) ++first;
  return first;
}
template <class I, class T>
pair<I, I> equal_range(I first, I last, const T &value)
{
  I low = std::lower_bound(first, last, value);
  return pair<I, I>(low, std::upper_bound(low, last, value));
}
template <class I, class T, class C>
pair<I, I> equal_range(I first, I last, const T &value, C before)
{
  I low = std::lower_bound(first, last, value, before);
  return pair<I, I>(low, std::upper_bound(low, last, value, before));
}
}
#include <vector>
#if __cplusplus >= 201103L
#include <chrono>
#include <initializer_list>
#include <memory>
namespace std
{
template <class S> class function;
template <class R, class... A>
class function<R(A...)>
{
  struct base
  {
    virtual R call(A... args) = 0;
    virtual base *clone() const = 0;
    virtual ~base() {}
  };
  template <class F>
  struct holder : base
  {
    F held;
    holder(const F &f) : held(f) {}
    R call(A... args) override { return held(static_cast<A &&>(args)...); }
    base *clone() const override { return new holder<F>(held); }
  };
  base *target = nullptr;

public:
  typedef R result_type;
  function() {}
  function(decltype(nullptr)) {}
  function(R (*f)(A...)) { if (f) target = new holder<R (*)(A...)>(f); }
  function(const function &o) { if (o.target) target = o.target->clone(); }
  function(function &&o) { target = o.target; o.target = nullptr; }
  template <class F> function(F f) { target = new holder<F>(f); }
  ~function() { delete target; }
  function &operator=(decltype(nullptr)) { delete target; target = nullptr; return *this; }
  function &operator=(const function &o)
  {
    if (this != &o)
    {
      base *next = o.target ? o.target->clone() : nullptr;
      delete target;
      target = next;
    }
    return *this;
  }
  function &operator=(function &&o)
  {
    if (this != &o)
    {
      delete target;
      target = o.target;
      o.target = nullptr;
    }
    return *this;
  }
  template <class F> function &operator=(F f)
  {
    base *next = new holder<F>(f);
    delete target;
    target = next;
    return *this;
  }
  void swap(function &o) { base *t = target; target = o.target; o.target = t; }
  explicit operator bool() const { return target != nullptr; }
  R operator()(A... args) const
  {
    __ESBMC_assert(target != nullptr, "call through an empty std::function");
    return target->call(static_cast<A &&>(args)...);
  }
};
template <class R, class... A>
bool operator==(const function<R(A...)> &f, decltype(nullptr)) { return !f; }
template <class R, class... A>
bool operator!=(const function<R(A...)> &f, decltype(nullptr)) { return static_cast<bool>(f); }

template <class T>
T min(initializer_list<T> values)
{
  const T *best = values.begin();
  for (const T *it = values.begin(); it != values.end(); ++it)
    if (*it < *best) best = it;
  return *best;
}
template <class T>
T max(initializer_list<T> values)
{
  const T *best = values.begin();
  for (const T *it = values.begin(); it != values.end(); ++it)
    if (*best < *it) best = it;
  return *best;
}
struct once_flag { bool done = false; };
template <class F, class... A>
void call_once(once_flag &flag, F &&f, A &&...args)
{
  if (!flag.done) { f(args...); flag.done = true; }
}
template <class T>
shared_ptr<T> atomic_load(const shared_ptr<T> *p) { return *p; }
template <class T>
void atomic_store(shared_ptr<T> *p, shared_ptr<T> v) { *p = v; }
#if __cplusplus >= 201402L
inline namespace literals { inline namespace chrono_literals {
constexpr chrono::duration<long long, ratio<3600>> operator""h(unsigned long long v)
{ return chrono::duration<long long, ratio<3600>>(v); }
constexpr chrono::duration<long long, ratio<60>> operator""min(unsigned long long v)
{ return chrono::duration<long long, ratio<60>>(v); }
constexpr chrono::seconds operator""s(unsigned long long v) { return chrono::seconds(v); }
constexpr chrono::milliseconds operator""ms(unsigned long long v) { return chrono::milliseconds(v); }
constexpr chrono::microseconds operator""us(unsigned long long v) { return chrono::microseconds(v); }
constexpr chrono::nanoseconds operator""ns(unsigned long long v) { return chrono::nanoseconds(v); }
}}
#endif
}
#endif
#endif
'''
HEADER_SHA256 = hashlib.sha256(HEADER.encode()).hexdigest()
