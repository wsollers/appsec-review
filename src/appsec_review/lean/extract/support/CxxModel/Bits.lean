import CxxModel.Core

/-! # Bit counts and absolute values

The compiler leaves the result open for one input each: zero for the counts, and the smallest number
for the absolute value. The functions they come from forbid that input, so it is an error here. -/

namespace CxxModel

/-- `__builtin_clz`: how many bits above the highest 1. -/
@[inline] def ctlzC (x : BitVec w) (s : Site) : M (BitVec w) :=
  if x == 0#w then M.ub .libPrecondition s else pure x.clz

/-- `__builtin_ctz`: how many bits below the lowest 1. -/
@[inline] def cttzC (x : BitVec w) (s : Site) : M (BitVec w) :=
  if x == 0#w then M.ub .libPrecondition s else pure x.ctz

/-- `abs`, `labs` and `llabs`. -/
@[inline] def absC (x : BitVec w) (s : Site) : M (BitVec w) :=
  if x == BitVec.intMin w then M.ub .signedOverflow s else pure x.abs

end CxxModel
