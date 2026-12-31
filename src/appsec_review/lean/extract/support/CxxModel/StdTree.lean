import CxxModel.Core
/-!
# CxxModel.StdTree

The functions of libstdc++ that walk and change the red-black tree under `std::map`, `std::set` and
their multi versions. Their code is in the shared library, so no model of it can be generated.

A node starts with its colour and the addresses of its parent, its left child and its right child. The
header of a tree has the root as its parent and the first and the last node as its children. The library
does not check that it is given such a tree. Neither do these definitions: with other links they do the
same steps, and report the first access that is not allowed.

The header stands for the end of the tree and has no element. What lies behind it is part of the map or of
the object around it, so reading an element there need not be an access that is not allowed. A model
therefore runs `checkElement` or `checkPrevious` before it uses or moves an iterator.
-/

namespace CxxModel.StdTree
open CxxModel

inductive Side
  | left
  | right
deriving DecidableEq, Repr

def Side.other : Side → Side
  | .left => .right
  | .right => .left

def Side.offset : Side → Int
  | .left => 16
  | .right => 24

abbrev red : BitVec 32 := 0#32
abbrev black : BitVec 32 := 1#32

/-! ## The members of a node -/

def field (x : Ptr) (o : Int) (s : Site) : M Ptr :=
  if x.isNull then M.ub .nullDeref s else ptrAdd x o s

def color (x : Ptr) (s : Site) : M (BitVec 32) := do loadInt 4 (← field x 0 s) 4 s
def setColor (x : Ptr) (c : BitVec 32) (s : Site) : M Unit := do storeInt 4 (← field x 0 s) c 4 s
def parent (x : Ptr) (s : Site) : M Ptr := do loadPtr (← field x 8 s) 8 s
def setParent (x v : Ptr) (s : Site) : M Unit := do storePtr (← field x 8 s) v 8 s
def child (d : Side) (x : Ptr) (s : Site) : M Ptr := do loadPtr (← field x d.offset s) 8 s
def setChild (d : Side) (x v : Ptr) (s : Site) : M Unit := do storePtr (← field x d.offset s) v 8 s

/-- A missing node counts as black. -/
def isBlack (x : Ptr) (s : Site) : M Bool :=
  if x.isNull then pure true else do pure ((← color x s) == black)

/-! ## Walking -/

/-- More than the number of nodes that fit into memory. A longer walk has come back to a node and never
ends, which `outOfFuel` tells. -/
def nodes : M Nat := fun m =>
  let size (n : Nat) (b : Block) := n + b.data.size
  .ok (m.dyn.foldl size (m.glob.foldl (fun n b => size n b.2) 0) / 8 + 1) m

/-- The last node on the way from `x` to side `d`. -/
def furthest (d : Side) (x : Ptr) (s : Site) : M Ptr := do
  M.loop (fun next x => do
    let c ← child d x s
    if c.isNull then pure x else next c) (← nodes) x

/-- Go up from `x` as long as it is the child on side `d`. The result is the last node and its parent. -/
def climb (d : Side) (x : Ptr) (s : Site) : M (Ptr × Ptr) := do
  M.loop (fun next x => do
    let y ← parent x s
    if (← ptrEq x (← child d y s) s) then next y else pure (x, y)) (← nodes) x

/-- The next node, or the header after the last one. -/
def increment (x : Ptr) (s : Site) : M Ptr := do
  let r ← child .right x s
  if !r.isNull then furthest .left r s
  else
    let (x, y) ← climb .right x s
    -- The two differ unless the walk began at the header of a tree with one node.
    if (← ptrEq (← child .right x s) y s) then pure x else pure y

/-- The node before `x`, which is the last one if `x` is the header. -/
def decrement (x : Ptr) (s : Site) : M Ptr := do
  let header ← if (← color x s) == red then ptrEq (← parent (← parent x s) s) x s else pure false
  if header then child .right x s
  else
    let l ← child .left x s
    if !l.isNull then furthest .right l s
    else
      let (_, y) ← climb .left x s
      pure y

/-! ## The end of a tree -/

/-- The header and the root are the only two that have each other as parent, and the root is black. The
header of an empty tree has no root and is its own first node. -/
def looksLikeHeader (x : Ptr) (s : Site) : M Bool := do
  if (← color x s) != red then pure false
  else
    let root ← parent x s
    if root.isNull then ptrEq (← child .left x s) x s else ptrEq (← parent root s) x s

/-- The answer of a look at memory that changes nothing. Links that cannot be read answer no. -/
def answer (look : M Bool) (m : Mem) : Bool :=
  match look m with
  | .ok b _ => b
  | _ => false

/-- Whether `x` is where a block starts. A header never is, because the comparison object of the map lies
before it. A node that comes from `new` always is. -/
def atStart : Ptr → Bool
  | .loc _ i => i == 0
  | .null => false

/-- Whether `x` is the end of a tree and not one of its nodes. -/
def isHeader (x : Ptr) (s : Site) (m : Mem) : Bool := !atStart x && answer (looksLikeHeader x s) m

/-- Whether going back from `x` leads to the header. -/
def isFirst (x : Ptr) (s : Site) (m : Mem) : Bool :=
  !isHeader x s m && answer (do
    if !(← child .left x s).isNull then pure false
    else
      let (x, y) ← climb .left x s
      fun m => .ok (isHeader x s m || isHeader y s m) m) m

/-- `x` has an element, and a next node or the end behind it. -/
def checkElement (x : Ptr) (s : Site) : M Unit := fun m =>
  if isHeader x s m then .ub .noElement s else .ok () m

/-- A node comes before `x`. -/
def checkPrevious (x : Ptr) (s : Site) : M Unit := fun m =>
  if isFirst x s m then .ub .noElement s else .ok () m

/-! ## Changing -/

/-- Put `y` where the tree has `x`, looking at side `d` of its parent first. -/
def replace (d : Side) (x y header : Ptr) (s : Site) : M Unit := do
  if (← ptrEq x (← parent header s) s) then setParent header y s
  else
    let p ← parent x s
    if (← ptrEq x (← child d p s) s) then setChild d p y s else setChild d.other p y s

/-- The child of `x` opposite to side `d` takes its place, and `x` becomes its child on side `d`. -/
def rotate (d : Side) (x header : Ptr) (s : Site) : M Unit := do
  let y ← child d.other x s
  setChild d.other x (← child d y s) s
  let c ← child d y s
  if !c.isNull then setParent c x s
  setParent y (← parent x s) s
  replace d x y header s
  setChild d y x s
  setParent x y s

/-- Restore the colours above the new red node `x`. -/
def recolor (x header : Ptr) (s : Site) : M Unit := do
  M.loop (fun next x => do
    if (← ptrEq x (← parent header s) s) then pure ()
    else
      let p ← parent x s
      if (← color p s) != red then pure ()
      else
        let g ← parent p s
        let d : Side := if (← ptrEq p (← child .left g s) s) then .left else .right
        let u ← child d.other g s
        let both ← if u.isNull then pure false else do pure ((← color u s) == red)
        if both then
          setColor p black s
          setColor u black s
          setColor g red s
          next g
        else
          let inner ← ptrEq x (← child d.other p s) s
          let x := if inner then p else x
          if inner then rotate d x header s
          setColor (← parent x s) black s
          setColor g red s
          rotate d.other g header s
          next x) (← nodes) x
  setColor (← parent header s) black s

/-- Make `x` a child of `p`, which is the header if the tree is empty. -/
def insertAndRebalance (left : Bool) (x p header : Ptr) (s : Site) : M Unit := do
  setParent x p s
  setChild .left x .null s
  setChild .right x .null s
  setColor x red s
  if left then
    setChild .left p x s
    if (← ptrEq p header s) then
      setParent header x s
      setChild .right header x s
    else if (← ptrEq p (← child .left header s) s) then setChild .left header x s
  else
    setChild .right p x s
    if (← ptrEq p (← child .right header s) s) then setChild .right header x s
  recolor x header s

/-- Take `z` out of the tree. The result is the node that took its place, possibly none, and its parent. -/
def takeOut (z header : Ptr) (s : Site) : M (Ptr × Ptr) := do
  let l ← child .left z s
  let r ← child .right z s
  if l.isNull || r.isNull then
    let x := if l.isNull then r else l
    let p ← parent z s
    if !x.isNull then setParent x p s
    replace .left z x header s
    if (← ptrEq (← child .left header s) z s) then
      setChild .left header (← if (← child .right z s).isNull then parent z s else furthest .left x s) s
    if (← ptrEq (← child .right header s) z s) then
      setChild .right header (← if (← child .left z s).isNull then parent z s else furthest .right x s) s
    pure (x, p)
  else
    -- The next node `y` takes the place and the colour of `z`, and its right child the place of `y`.
    let y ← furthest .left r s
    let x ← child .right y s
    setParent l y s
    setChild .left y (← child .left z s) s
    let near ← ptrEq y (← child .right z s) s
    let p ← if near then pure y else parent y s
    if !near then
      if !x.isNull then setParent x (← parent y s) s
      setChild .left (← parent y s) x s
      setChild .right y (← child .right z s) s
      setParent (← child .right z s) y s
    replace .left z y header s
    setParent y (← parent z s) s
    let c ← color y s
    setColor y (← color z s) s
    setColor z c s
    pure (x, p)

/-- Restore the number of black nodes on each path, which is one too low at `x`, the child of `p`. -/
def refill (x p header : Ptr) (s : Site) : M Unit := do
  let x ← M.loop (fun next (x, p) => do
    if (← ptrEq x (← parent header s) s) then pure x
    else if !(← isBlack x s) then pure x
    else
      let d : Side := if (← ptrEq x (← child .left p s) s) then .left else .right
      let w ← child d.other p s
      let turned := (← color w s) == red
      if turned then
        setColor w black s
        setColor p red s
        rotate d p header s
      let w ← if turned then child d.other p s else pure w
      let near ← isBlack (← child d w s) s
      let far ← isBlack (← child d.other w s) s
      if near && far then
        setColor w red s
        next (p, ← parent p s)
      else
        if far then
          setColor (← child d w s) black s
          setColor w red s
          rotate d.other w header s
        let w ← if far then child d.other p s else pure w
        setColor w (← color p s) s
        setColor p black s
        let o ← child d.other w s
        if !o.isNull then setColor o black s
        rotate d p header s
        pure x) (← nodes) (x, p)
  if !x.isNull then setColor x black s

/-- The result is the node that the caller has to release, which always is `z`. -/
def rebalanceForErase (z header : Ptr) (s : Site) : M Ptr := do
  let (x, p) ← takeOut z header s
  if (← color z s) != red then refill x p header s
  pure z

end CxxModel.StdTree
