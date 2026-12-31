import AppsecReviewProof.Maps.Insert
import AppsecReviewProof.Maps.Refill
/-! `_Rb_tree_rebalance_for_erase` of the library on a red-black tree: taking the node out. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)
open Rules

/-! ### The operation in steps -/

/-- The header's link to the outermost node on side `d`, after `x` took the place of `z`. -/
def edge (d : Side) (z x hdr : Ptr) (s : Site) : M Unit :=
  StdTree.child d hdr s >>= fun f => ptrEq f z s >>= fun e =>
    if e then StdTree.child d.other z s >>= fun r =>
      (if r.isNull then StdTree.parent z s else StdTree.furthest d x s) >>= fun v => StdTree.setChild d hdr v s
    else pure ()

/- `edge` as it stands in the library's code, where each branch goes on with the rest. -/
theorem edge_then {β : Type} (d : Side) (z x hdr : Ptr) (s : Site) (k : M β) :
    (StdTree.child d hdr s >>= fun f => ptrEq f z s >>= fun e =>
      if e then StdTree.child d.other z s >>= fun r =>
        if r.isNull then StdTree.parent z s >>= fun v => StdTree.setChild d hdr v s >>= fun _ => k
        else StdTree.furthest d x s >>= fun v => StdTree.setChild d hdr v s >>= fun _ => k
      else k) = (edge d z x hdr s >>= fun _ => k) := by
  unfold edge
  simp only [bind_assoc3]
  refine bind_congr fun f => bind_congr fun e => ?_
  cases e
  · rfl
  · simp only [ite_true, bind_assoc3]
    exact bind_congr fun r => by cases r.isNull <;> rfl

/-- `z` has at most one child, which is `x`. -/
def takeOne (z x hdr : Ptr) (s : Site) : M (Ptr × Ptr) :=
  StdTree.parent z s >>= fun p => link x p s >>= fun _ => StdTree.replace .left z x hdr s >>= fun _ =>
    edge .left z x hdr s >>= fun _ => edge .right z x hdr s >>= fun _ => pure (x, p)

/-- `y` takes the place and the colour of `z`. -/
def swapIn (z x y p hdr : Ptr) (s : Site) : M (Ptr × Ptr) :=
  StdTree.replace .left z y hdr s >>= fun _ => StdTree.parent z s >>= fun q => StdTree.setParent y q s >>= fun _ =>
    StdTree.color y s >>= fun c => StdTree.color z s >>= fun k => StdTree.setColor y k s >>= fun _ =>
      StdTree.setColor z c s >>= fun _ => pure (x, p)

/-- `z` has two children. The next node `y` takes its place, and `x` that of `y`. -/
def takeTwo (z l r hdr : Ptr) (s : Site) : M (Ptr × Ptr) :=
  StdTree.furthest .left r s >>= fun y => StdTree.child .right y s >>= fun x => StdTree.setParent l y s >>= fun _ =>
    StdTree.child .left z s >>= fun l => StdTree.setChild .left y l s >>= fun _ => StdTree.child .right z s >>= fun r =>
      ptrEq y r s >>= fun near =>
        if near then swapIn z x y y hdr s
        else StdTree.parent y s >>= fun p =>
          (if x.isNull then pure () else StdTree.parent y s >>= fun q => StdTree.setParent x q s) >>= fun _ =>
          StdTree.parent y s >>= fun q => StdTree.setChild .left q x s >>= fun _ => StdTree.child .right z s >>= fun r =>
          StdTree.setChild .right y r s >>= fun _ => StdTree.child .right z s >>= fun r => StdTree.setParent r y s >>= fun _ =>
          swapIn z x y p hdr s

theorem takeOut_eq (z hdr : Ptr) (s : Site) : StdTree.takeOut z hdr s = (StdTree.child .left z s >>= fun l =>
    StdTree.child .right z s >>= fun r =>
      if l.isNull || r.isNull then takeOne z (if l.isNull then r else l) hdr s else takeTwo z l r hdr s) := by
  unfold StdTree.takeOut
  refine bind_congr fun l => bind_congr fun r => ?_
  cases (l.isNull || r.isNull) with
  | true =>
    simp only [ite_true]
    generalize (if l.isNull = true then r else l) = x
    unfold takeOne link
    refine bind_congr fun p => ?_
    cases x.isNull <;>
      simp only [Bool.not_true, Bool.not_false, Bool.false_eq_true, ite_true, ite_false, bind_assoc3, M.pure_bind']
    · refine bind_congr fun _ => bind_congr fun _ => Eq.trans ?_ (edge_then .left z x hdr s _)
      rw [← edge_then .right z x hdr s (pure (x, p))]
      try rfl
    · refine bind_congr fun _ => Eq.trans ?_ (edge_then .left z x hdr s _)
      rw [← edge_then .right z x hdr s (pure (x, p))]
      try rfl
  | false =>
    simp only [Bool.false_eq_true, ite_false]
    unfold takeTwo swapIn
    refine bind_congr fun y => bind_congr fun x => bind_congr fun _ => bind_congr fun l => bind_congr fun _ =>
      bind_congr fun r => bind_congr fun near => ?_
    cases near with
    | true => rfl
    | false =>
      refine bind_congr fun p => ?_
      cases x.isNull
      · simp only [Bool.not_false, Bool.false_eq_true, ite_true, ite_false, bind_assoc3]
      · rfl

theorem erase_eq (z hdr : Ptr) (s : Site) : StdTree.rebalanceForErase z hdr s = (StdTree.takeOut z hdr s >>= fun r =>
    StdTree.color z s >>= fun c => (if c != StdTree.red then StdTree.refill r.1 r.2 hdr s else pure ()) >>= fun _ => pure z) := by
  unfold StdTree.rebalanceForErase
  refine bind_congr fun r => bind_congr fun c => ?_
  cases (c != StdTree.red) <;> rfl

/-! ### The outermost nodes -/

/-- The first node of a list, or the last one. -/
def outer : Side → List Nat → Option Nat
  | .left, l => l.head?
  | .right, l => l.getLast?

theorem outer_mem {d : Side} {l : List Nat} {b : Nat} (h : outer d l = some b) : b ∈ l := by
  cases d
  · exact List.mem_of_head? h
  · exact List.mem_of_getLast? h

/-- All other nodes are on one side of `a`, the outermost node on side `d`. -/
def Alone : Side → List Nat → List Nat → Prop
  | .left, pre, _ => pre = []
  | .right, _, post => post = []

theorem outer_cut (d e : Side) {pre os post : List Nat} {a : Nat} (once : (pre ++ seq e [] a os ++ post).Nodup) :
    outer d (pre ++ seq e [] a os ++ post) = some a ∧ (e = d ∨ os = []) ∧ Alone d pre post ∨
      outer d (pre ++ seq e [] a os ++ post) ≠ some a ∧ outer d (pre ++ os ++ post) = outer d (pre ++ seq e [] a os ++ post) := by
  cases d with
  | left =>
    rcases pre with _ | ⟨b, pre⟩
    · cases e with
      | left => exact .inl ⟨by simp [seq, outer], .inl rfl, rfl⟩
      | right =>
        rcases os with _ | ⟨b, os⟩
        · exact .inl ⟨by simp [seq, outer], .inr rfl, rfl⟩
        · refine .inr ⟨?_, by simp [seq, outer]⟩
          have : b ≠ a := by
            rintro rfl
            simp [seq] at once
          simp [seq, outer, this]
    · refine .inr ⟨?_, by simp [outer]⟩
      have : b ≠ a := by
        rintro rfl
        cases e <;> simp [seq] at once
      simp [outer, this]
  | right =>
    rcases List.eq_nil_or_concat post with rfl | ⟨post, b, rfl⟩
    · cases e with
      | right => exact .inl ⟨by simp [seq, outer, List.getLast?_append], .inl rfl, rfl⟩
      | left =>
        rcases List.eq_nil_or_concat os with rfl | ⟨os, b, rfl⟩
        · exact .inl ⟨by simp [seq, outer, List.getLast?_append], .inr rfl, rfl⟩
        · refine .inr ⟨?_, by simp [seq, outer, List.getLast?_append, List.getLast?_cons]⟩
          have : b ≠ a := by
            rintro rfl
            simp [seq, List.nodup_append] at once
          simp [seq, outer, List.getLast?_append, List.getLast?_cons, this]
    · refine .inr ⟨?_, by simp [outer, List.getLast?_append]⟩
      have : b ≠ a := by
        rintro rfl
        cases e <;> simp [seq, List.nodup_append] at once
      simp [outer, List.getLast?_append, this]

/-- The node furthest on side `d`, and where it hangs. -/
theorem Runs.furthest {cs : List Ptr} {V : Ptr → Cell} (d : Side) {up x : Ptr} {ns : List Nat} {k : Nat} {c : Bool}
    (t : T V up x ns k c) (hx : x ≠ .null) (once : ns.Nodup) (hc : ∀ b ∈ ns, start b ∈ cs) (s : Site)
    {Q : Ptr → (Ptr → Cell) → Prop} (q : ∀ b rest, ns = seq d [] b rest → (V (start b)).kid d = .null →
      (x = start b ∨ ∃ e ∈ rest, (V (start b)).up = start e ∧ (V (start e)).kid d = start b) → Q (start b) V) :
    Runs cs V (StdTree.furthest d x s) Q := by
  unfold StdTree.furthest
  refine .bind (.nodes once hc fun n hn => ?_)
  show Runs cs V (M.loop (going d s) n x) Q
  replace hn : ns.length < n := by omega
  clear once
  induction n generalizing up x ns k c with
  | zero => omega
  | succ n ih =>
    show Runs cs V (going d s (M.loop (going d s) n) x) Q
    unfold going
    obtain ⟨b, ks, os, h, c1, c2, hb, hu, _, near, _, _, hns, _⟩ := t.inv hx d
    subst hns
    step .child (hb ▸ hc b (by cases d <;> simp [seq]))
    by_cases h0 : (V x).kid d = .null
    · rw [h0, null_is]
      simp only [ite_true]
      obtain ⟨rfl, _⟩ := near.empty h0
      rw [hb] at h0 ⊢
      exact .pure (q b os rfl h0 (.inl hb))
    · rw [isNull_of h0]
      simp only [Bool.false_eq_true, ite_false]
      refine ih near h0 (fun z hz => hc z (by cases d <;> simp [seq, hz])) (fun b' rest e1 e2 e3 => ?_)
        (by cases d <;> simp only [seq, List.length_append, List.length_cons] at hn <;> omega)
      subst e1
      refine q b' (seq d rest b os) (by cases d <;> simp [seq]) e2 (.inr ?_)
      rcases e3 with e3 | ⟨e, he, e3, e4⟩
      · exact ⟨b, by cases d <;> simp [seq], by rw [← e3, near.parent h0, hb], by rw [← hb, e3]⟩
      · exact ⟨e, by cases d <;> simp [seq, he], e3, e4⟩

/-! ### Where the links lead -/

section
variable {V W : Ptr → Cell} {hdr u x : Ptr} {pre post : List Nat} {a h : Nat} {pd : Bool}

/-- If nothing is on side `d` of the hole, its parent is the next node on the other side. -/
theorem Ctx.next (t : Ctx V hdr u x pre post h pd) (d : Side) (e : Alone d pre post) : u = startOr hdr (outer d (pre ++ post)) := by
  cases t with
  | top hu _ h1 h2 =>
    subst h1 h2
    cases d <;> exact hu
  | @down _ _ _ b _ _ f pre post _ _ ss _ _ _ hu _ _ _ _ _ _ _ h1 h2 =>
    subst h1 h2
    cases d <;> cases f <;> simp [Alone, before, behind] at e
    · obtain rfl := e
      simpa [before, behind, outer, startOr] using hu
    · obtain rfl := e
      simpa [before, behind, outer, startOr, List.getLast?_append] using hu

/-- The root is the hole, or one of the other nodes. -/
theorem Ctx.which (t : Ctx V hdr u x pre post h pd) (own : ∀ b, hdr ≠ start b) :
    u = hdr ∧ (V hdr).up = x ∨ u ≠ hdr ∧ (∃ b ∈ pre ++ post, u = start b) ∧ ∃ b ∈ pre ++ post, (V hdr).up = start b := by
  by_cases e : u = hdr
  · refine .inl ⟨e, ?_⟩
    cases t with
    | top _ hr => exact hr
    | @down _ _ _ b _ _ _ _ _ _ _ _ _ _ _ hu => exact absurd (e.symm.trans hu) (own b)
  · exact .inr ⟨e, t.up_mem.resolve_left e, t.root.resolve_left fun h => e h.1⟩

theorem T.links {up : Ptr} {ns : List Nat} {k : Nat} {c : Bool} (t : T V up x ns k c) : ∀ b ∈ ns,
    (∀ d, (V (start b)).kid d = .null ∨ ∃ e ∈ ns, (V (start b)).kid d = start e ∧ (V (start e)).up = start b) ∧
      (x = start b ∧ (V (start b)).up = up ∨ ∃ e ∈ ns, (V (start b)).up = start e ∧ ∃ d, (V (start e)).kid d = start b) := by
  induction t with
  | nil =>
    intro b hb
    cases hb
  | @node up x b h k ls rs ns c c1 c2 hx hu hc hl hr hb hn hk il ir =>
    subst hn
    have part : ∀ (d : Side) (zs : List Nat) (k' : Nat) (c' : Bool), T V x ((V x).kid d) zs k' c' →
        (∀ z ∈ zs, z ∈ ls ++ b :: rs) → (∀ b' ∈ zs,
          (∀ f, (V (start b')).kid f = .null ∨ ∃ e ∈ zs, (V (start b')).kid f = start e ∧ (V (start e)).up = start b') ∧
          ((V x).kid d = start b' ∧ (V (start b')).up = x ∨
            ∃ e ∈ zs, (V (start b')).up = start e ∧ ∃ f, (V (start e)).kid f = start b')) →
        ∀ b' ∈ zs, (∀ f, (V (start b')).kid f = .null ∨
            ∃ e ∈ ls ++ b :: rs, (V (start b')).kid f = start e ∧ (V (start e)).up = start b') ∧
          (x = start b' ∧ (V (start b')).up = up ∨
            ∃ e ∈ ls ++ b :: rs, (V (start b')).up = start e ∧ ∃ f, (V (start e)).kid f = start b') := by
      intro d zs k' c' t sub ih b' hb'
      obtain ⟨i1, i2⟩ := ih b' hb'
      refine ⟨fun f => (i1 f).imp id fun ⟨e, he, h⟩ => ⟨e, sub e he, h⟩, .inr ?_⟩
      rcases i2 with ⟨h1, h2⟩ | ⟨e, he, h⟩
      · exact ⟨b, by simp, h2.trans hx, d, hx ▸ h1⟩
      · exact ⟨e, sub e he, h⟩
    have own : ∀ (d : Side) (zs : List Nat) (k' : Nat) (c' : Bool), T V x ((V x).kid d) zs k' c' →
        (∀ z ∈ zs, z ∈ ls ++ b :: rs) → (V (start b)).kid d = .null ∨
          ∃ e ∈ ls ++ b :: rs, (V (start b)).kid d = start e ∧ (V (start e)).up = start b := by
      intro d zs k' c' t sub
      rw [← hx]
      rcases t.root with e | ⟨e, he, h⟩
      · exact .inl e
      · refine .inr ⟨e, sub e he, h, ?_⟩
        rw [← h]
        exact t.parent (h ▸ start_ne e)
    intro b' hb'
    rcases List.mem_append.1 hb' with h | h
    · exact part .left ls _ _ hl (by simp +contextual) il b' h
    · rcases List.mem_cons.1 h with rfl | h
      · refine ⟨fun d => ?_, .inl ⟨hx, by rw [← hx]; exact hu⟩⟩
        cases d
        · exact own .left ls _ _ hl (by simp +contextual)
        · exact own .right rs _ _ hr (by simp +contextual)
      · exact part .right rs _ _ hr (by simp +contextual) ir b' h

/-! ### Cutting out a node with at most one child -/

/-- `W` is `V` with `x` below `u` where `V` has `a`. -/
structure Cut (V W : Ptr → Cell) (hdr a x u : Ptr) (all : List Nat) : Prop where
  other : ∀ b ∈ all, start b ≠ x → start b ≠ u → W (start b) = V (start b)
  inner : x ≠ .null → W x = { V x with up := u }
  node : u ≠ hdr → (W u).dark = (V u).dark ∧ (W u).up = (V u).up ∧
    ∀ f, (W u).kid f = if (V u).kid f = a then x else (V u).kid f
  top : (W hdr).up = if (V hdr).up = a then x else (V hdr).up

theorem Ctx.cut {all : List Nat} (t : Ctx V hdr u (start a) pre post h pd) (cut : Cut V W hdr (start a) x u all)
    (own : ∀ b, hdr ≠ start b) (ha : a ∉ pre ++ post) (hx : ∀ b ∈ pre ++ post, start b ≠ x) (once : (pre ++ post).Nodup)
    (hall : ∀ b ∈ pre ++ post, b ∈ all) : Ctx W hdr u x pre post h pd := by
  have hw := t.which own
  cases t with
  | top hu hr h1 h2 h3 => exact .top hu (by rw [cut.top, hr]; simp) h1 h2 h3
  | @down _ _ g b _ k e pre post _ _ ss _ sc pd hu hg hc hk hs hb hh above h1 h2 =>
    subst h1 h2
    have nd := (hole_perm e pre ss b post).nodup_iff.1 once
    simp only [List.nodup_cons, List.nodup_append, List.mem_append, not_or] at nd
    have uh : u ≠ hdr := fun e' => own b (e'.symm.trans hu)
    obtain ⟨n1, n2, n3⟩ := cut.node uh
    have same : ∀ z, z ≠ b → z ∈ before e pre ss b ++ behind e b ss post → W (start z) = V (start z) := fun z hz hm =>
      cut.other z (hall z hm) (hx z hm) fun e' => hz (start_inj (e'.trans hu))
    have root : (V hdr).up ≠ start a := by
      obtain ⟨z, hz, e'⟩ := (hw.resolve_left fun h => uh h.1).2.2
      rw [e']
      exact fun e' => ha (start_inj e' ▸ hz)
    have sib : (V u).kid e.other ≠ start a := by
      rcases hs.root with e' | ⟨z, hz, e'⟩
      · rw [e']
        exact (start_ne a).symm
      · rw [e']
        exact fun e' => ha (start_inj e' ▸ hole_mem (.inr (.inl hz)))
    refine .down e hu (n2.trans hg) (n1.trans hc) (by rw [n3, hk]; simp) ?_ hb hh
      (above.same (fun z hz => same z ?_ (hole_mem (.inr (.inr hz)))) (by rw [cut.top, ite_eq_right root])) rfl rfl
    · rw [n3, ite_eq_right sib]
      exact hs.same fun z hz => same z (fun e' => nd.1.1 (e' ▸ hz)) (hole_mem (.inr (.inl hz)))
    · rintro rfl
      rcases List.mem_append.1 hz with hz | hz
      · exact nd.1.2.1 hz
      · exact nd.1.2.2 hz

/-- The tree around the node `a`, which has no child on side `e`. -/
structure Opened (V : Ptr → Cell) (hdr : Ptr) (a : Nat) (e : Side) (l1 l2 pre os post : List Nat) (h : Nat) (c pd : Bool) :
    Prop where
  low : T V (start a) ((V (start a)).kid e.other) os h c
  above : Ctx V hdr (V (start a)).up (start a) pre post (h + (V (start a)).dark.toNat) pd
  light : (V (start a)).dark = true ∨ c = true ∧ pd = true
  whole : l1 ++ a :: l2 = pre ++ seq e [] a os ++ post
  rest : l1 ++ l2 = pre ++ os ++ post

theorem T.opened {l1 l2 : List Nat} {k : Nat} (t : T V hdr (V hdr).up (l1 ++ a :: l2) k true) (once : (l1 ++ a :: l2).Nodup)
    (e : Side) (h0 : (V (start a)).kid e = .null) : ∃ pre os post h c pd, Opened V hdr a e l1 l2 pre os post h c pd := by
  obtain ⟨v, ns, pre, post, h, c, pd, t1, ctx, hc, hall⟩ :=
    locate t (a := a) (by simp) (pre := []) (post := []) (pd := false) (.top rfl rfl rfl rfl rfl) (.inl rfl)
  obtain ⟨b, ks, os, h', c1, c2, hb, hu, hd, near, low, col, hns, hk⟩ := t1.inv (start_ne a) e
  obtain rfl := start_inj hb
  obtain ⟨rfl, _, _⟩ := near.empty h0
  subst hns hu hd hk
  have whole : l1 ++ a :: l2 = pre ++ seq e [] a os ++ post := by simpa using hall.symm
  refine ⟨pre, os, post, h', c2, pd, low, ctx, ?_, whole, ?_⟩
  · by_cases hd : (V (start a)).dark = true
    · exact .inl hd
    · exact .inr ⟨(col.resolve_left hd).2, hc.resolve_left hd⟩
  · cases e with
    | left =>
      obtain ⟨e1, e2⟩ := once_split once (l' := pre) (r' := os ++ post) (by rw [whole]; simp [seq])
      rw [e1, e2, List.append_assoc]
    | right =>
      obtain ⟨e1, e2⟩ := once_split once (l' := pre ++ os) (r' := post) (by rw [whole]; simp [seq])
      rw [e1, e2]

variable {e : Side} {l1 l2 os : List Nat} {c : Bool}

theorem Opened.perm (o : Opened V hdr a e l1 l2 pre os post h c pd) :
    List.Perm (l1 ++ a :: l2) (a :: (os ++ (pre ++ post))) := by
  rw [o.whole]
  exact List.perm_iff_count.2 fun z => by
    cases e <;> simp only [seq, List.count_append, List.count_cons, List.count_nil] <;> omega

theorem Cut.parts (o : Opened V hdr a e l1 l2 pre os post h c pd) (once : (l1 ++ a :: l2).Nodup) (own : ∀ b, hdr ≠ start b)
    (cut : Cut V W hdr (start a) ((V (start a)).kid e.other) (V (start a)).up (l1 ++ l2)) :
    T W (V (start a)).up ((V (start a)).kid e.other) os h c ∧
      Ctx W hdr (V (start a)).up ((V (start a)).kid e.other) pre post (h + (V (start a)).dark.toNat) pd := by
  have nd := o.perm.nodup_iff.1 once
  obtain ⟨na, nd⟩ := List.nodup_cons.1 nd
  obtain ⟨no, np, nx⟩ := List.nodup_append.1 nd
  have mem : ∀ z, z ∈ os ∨ z ∈ pre ++ post → z ∈ l1 ++ l2 := fun z hz => by
    rw [o.rest]
    simp only [List.mem_append] at hz ⊢
    grind
  refine ⟨o.low.under no (fun z hz hne => cut.other z (mem z (.inl hz)) hne fun e' => ?_) cut.inner,
    o.above.cut cut own (fun h => na (List.mem_append_right _ h)) (fun z hz e' => ?_) np fun z hz => mem z (.inr hz)⟩
  · rcases o.above.up_mem with h | ⟨b, hb, h⟩
    · exact own z (h.symm.trans e'.symm)
    · exact nx z hz b hb (start_inj (e'.trans h))
  · rcases o.low.root with h | ⟨b, hb, h⟩
    · exact start_ne z (e'.trans h)
    · exact nx b hb z hz (start_inj (h.symm.trans e'.symm))

/-- The tree without a node that was at the parent of `x`, below `p`. If the node was black, the paths through `x` have
one black node less than the others. -/
structure Gap (W : Ptr → Cell) (hdr : Ptr) (all : List Nat) (x p : Ptr) (k : Bool) : Prop where
  black : k = true → ∃ pre os post h c pd, T W p x os h c ∧ Ctx W hdr p x pre post (h + 1) pd ∧ pre ++ os ++ post = all
  red : k = false → ∃ j, T W hdr (W hdr).up all j true

theorem Cut.gap (o : Opened V hdr a e l1 l2 pre os post h c pd) (once : (l1 ++ a :: l2).Nodup) (own : ∀ b, hdr ≠ start b)
    (cut : Cut V W hdr (start a) ((V (start a)).kid e.other) (V (start a)).up (l1 ++ l2)) :
    Gap W hdr (l1 ++ l2) ((V (start a)).kid e.other) (V (start a)).up (V (start a)).dark := by
  obtain ⟨t, ctx⟩ := cut.parts o once own
  constructor
  · intro hk
    rw [hk] at ctx
    exact ⟨pre, os, post, h, c, pd, t, ctx, o.rest.symm⟩
  · intro hk
    rw [hk] at ctx
    obtain ⟨rfl, _⟩ := o.light.resolve_left (by simp [hk])
    obtain ⟨j, whole⟩ := ctx.plug t (.inl rfl)
    exact ⟨j, by rw [o.rest]; exact whole⟩
end

/-! ### Taking out a node with at most one child -/

theorem cut_perm (e : Side) (pre os post : List Nat) (a : Nat) :
    List.Perm (pre ++ seq e [] a os ++ post) (a :: (os ++ (pre ++ post))) :=
  List.perm_iff_count.2 fun z => by
    cases e <;> simp only [seq, List.count_append, List.count_cons, List.count_nil] <;> omega

/-- The header's link on side `d` is right again. -/
theorem Runs.edge {hdr : Ptr} {cs : List Ptr} {W : Ptr → Cell} {u x : Ptr} {pre os post : List Nat} {a h h' : Nat} {c pd : Bool}
    (d e : Side) (t : T W u x os h c) (ctx : Ctx W hdr u x pre post h' pd) (hh : hdr ∈ cs) (own : ∀ b, hdr ≠ start b)
    (once : (pre ++ seq e [] a os ++ post).Nodup) (hc : ∀ b ∈ pre ++ seq e [] a os ++ post, start b ∈ cs)
    (hu : (W (start a)).up = u) (h0 : (W (start a)).kid e = .null) (hx : (W (start a)).kid e.other = x)
    (first : (W hdr).kid d = startOr hdr (outer d (pre ++ seq e [] a os ++ post))) (s : Site) {Q : Unit → (Ptr → Cell) → Prop}
    (q : ∀ W' : Ptr → Cell, (∀ z, z ≠ hdr → W' z = W z) → (W' hdr).up = (W hdr).up → (W' hdr).dark = (W hdr).dark →
      (W' hdr).kid d = startOr hdr (outer d (pre ++ os ++ post)) → (W' hdr).kid d.other = (W hdr).kid d.other → Q () W') :
    Runs cs W (edge d (start a) x hdr s) Q := by
  have fin : ∀ v, v = startOr hdr (outer d (pre ++ os ++ post)) → Runs cs W (StdTree.setChild d hdr v s) Q := fun v hv =>
    .setChild hh (q _ (fun z hz => put_other hz) (by rw [put_self]) (by rw [put_self]) (by rw [put_self]; simpa using hv)
      (by rw [put_self]; simp))
  have hac : start a ∈ cs := hc a (by cases e <;> simp [seq])
  unfold CxxMaps.edge
  step .child hh
  rw [first]
  rcases outer_cut d e once with ⟨h1, h2, h3⟩ | ⟨h1, h2⟩
  · rw [h1, show startOr hdr (some a) = start a from rfl]
    step .eq (.inr hac) (.inr hac)
    simp only [decide_true, ite_true]
    step .child hac
    by_cases x0 : x = .null
    · obtain ⟨rfl, _⟩ := t.empty x0
      have none : (W (start a)).kid d.other = .null := by
        rcases side_or e d.other with e' | e'
        · rw [e', h0]
        · rw [e', hx, x0]
      rw [none, null_is]
      simp only [ite_true]
      step .parent hac
      rw [hu]
      exact fin u (by simpa only [List.append_nil] using ctx.next d h3)
    · have some : os ≠ [] := by
        rintro rfl
        rcases t.root with e' | ⟨_, hb, _⟩
        · exact x0 e'
        · cases hb
      have ed := h2.resolve_right some
      rw [ed] at hx
      rw [hx, isNull_of x0]
      simp only [Bool.false_eq_true, ite_false]
      have oo : os.Nodup := (List.nodup_append.1 (List.nodup_cons.1 ((cut_perm e pre os post a).nodup_iff.1 once)).2).1
      refine .bind (.furthest d t x0 oo (fun b hb => hc b (by cases e <;> simp [seq, hb])) s fun b rest e1 _ _ => ?_)
      try dsimp only
      refine fin _ ?_
      rw [e1]
      cases d with
      | left =>
        rw [show pre = [] from h3]
        rfl
      | right =>
        rw [show post = [] from h3]
        simp [seq, outer, startOr, List.getLast?_append]
  · have far : startOr hdr (outer d (pre ++ seq e [] a os ++ post)) ∈ cs ∧
        startOr hdr (outer d (pre ++ seq e [] a os ++ post)) ≠ start a := by
      cases ho : outer d (pre ++ seq e [] a os ++ post) with
      | none => exact ⟨hh, own a⟩
      | some b => exact ⟨hc b (outer_mem ho), fun e' => h1 (ho.trans (congrArg some (start_inj e')))⟩
    step .eq (.inr far.1) (.inr hac)
    simp only [decide_eq_false far.2, Bool.false_eq_true, ite_false]
    exact .pure (q W (fun _ _ => rfl) rfl rfl (by rw [first, h2]) rfl)

/-- Only the header's other members have changed. -/
theorem Cut.header {V W W' : Ptr → Cell} {hdr a x u : Ptr} {all : List Nat} (cut : Cut V W hdr a x u all)
    (own : ∀ b, hdr ≠ start b) (hx : x ≠ hdr) (hw : ∀ z, z ≠ hdr → W' z = W z) (hu : (W' hdr).up = (W hdr).up) :
    Cut V W' hdr a x u all :=
  ⟨fun b hb h1 h2 => (hw _ (own b).symm).trans (cut.other b hb h1 h2), fun h => (hw x hx).trans (cut.inner h),
    fun h => by rw [hw u h]; exact cut.node h, hu.trans cut.top⟩

/-- The node `a` is out of the tree, whose nodes are now `all`. If `a` has the colour black, a black node is missing on
the paths through `x`, below `p`. -/
structure Taken (W : Ptr → Cell) (hdr : Ptr) (a : Nat) (all : List Nat) (x p : Ptr) : Prop where
  gap : Gap W hdr all x p (W (start a)).dark
  first : (W hdr).kid .left = startOr hdr all.head?
  last : (W hdr).kid .right = startOr hdr all.getLast?
  dark : (W hdr).dark = false

section
variable {V : Ptr → Cell} {hdr : Ptr} {cs : List Ptr} {l1 l2 pre os post : List Nat} {a h : Nat} {e : Side} {c pd : Bool}

theorem Runs.takeOne (E : Env hdr cs (l1 ++ a :: l2)) (sh : Rooted V hdr (l1 ++ a :: l2))
    (o : Opened V hdr a e l1 l2 pre os post h c pd) (h0 : (V (start a)).kid e = .null) (s : Site) :
    Runs cs V (takeOne (start a) ((V (start a)).kid e.other) hdr s) fun r W => Taken W hdr a (l1 ++ l2) r.1 r.2 := by
  obtain ⟨na, nd⟩ := List.nodup_cons.1 (o.perm.nodup_iff.1 E.once)
  obtain ⟨_, np, nx⟩ := List.nodup_append.1 nd
  have na' : a ∉ pre ++ post := fun h => na (List.mem_append_right _ h)
  have mem : ∀ z, z = a ∨ z ∈ os ∨ z ∈ pre ++ post → z ∈ l1 ++ a :: l2 := fun z hz => by
    rw [o.perm.mem_iff]
    simpa only [List.mem_cons, List.mem_append] using hz
  have hac : start a ∈ cs := E.node a (mem a (.inl rfl))
  have low := o.low
  have above := o.above
  have parts := fun W cut => Cut.parts (W := W) o E.once E.own cut
  have gap := fun W cut => Cut.gap (W := W) o E.once E.own cut
  generalize hx : (V (start a)).kid e.other = x at low parts gap ⊢
  generalize hu : (V (start a)).up = u at above parts gap ⊢
  have rx := low.root
  have ru := above.up_mem
  have xu : x ≠ u := by
    rcases rx with e1 | ⟨b, hb, e1⟩ <;> rcases ru with e2 | ⟨b', hb', e2⟩ <;> rw [e1, e2]
    · exact E.real.symm
    · exact (start_ne b').symm
    · exact (E.own b).symm
    · exact fun e' => nx b hb b' hb' (start_inj e')
  have xh : x ≠ hdr := by
    rcases rx with e1 | ⟨b, _, e1⟩ <;> rw [e1]
    · exact E.real.symm
    · exact (E.own b).symm
  have ax : start a ≠ x := low.root_ne fun h => na (List.mem_append_left _ h)
  have au : start a ≠ u := by
    rcases ru with e2 | ⟨b, hb, e2⟩ <;> rw [e2]
    · exact (E.own a).symm
    · exact fun e' => na' (start_inj e' ▸ hb)
  have px : ∀ b ∈ pre ++ post, start b ≠ x := fun b hb => low.root_ne fun h => nx b h b hb rfl
  unfold CxxMaps.takeOne
  step .parent hac
  rw [hu]
  refine .bind (.link (rx.imp id fun ⟨b, hb, e'⟩ => e' ▸ E.node b (mem b (.inr (.inl hb)))) fun V1 k1 k2 => ?_)
  try dsimp only
  have above1 := above.same (W := V1) (fun b hb => k2 _ (px b hb)) (by rw [k2 hdr xh.symm])
  refine .bind (.replace E above1 rfl hac na' (fun b hb => mem b (.inr (.inr hb))) np (by rw [k2 _ ax]; exact hu) .left s
    fun V2 _ sw => ?_)
  try dsimp only
  have cut : Cut V V2 hdr (start a) x u (l1 ++ l2) := by
    refine ⟨fun b _ h1 h2 => by rw [sw.other _ h2, k2 _ h1], fun h => by rw [sw.other _ xu, k1 h], fun h => ?_, ?_⟩
    · obtain ⟨n1, n2⟩ := sw.node h
      have eu : V1 u = V u := k2 u xu.symm
      exact ⟨by rw [sw.dark, eu], by rw [n1, eu], fun f => by rw [n2, eu]⟩
    · rcases above.which E.own with ⟨e1, e2⟩ | ⟨e1, _, b, hb, e2⟩
      · have := (sw.top e1).1
        rw [e1] at this
        rw [this, e2]
        simp
      · have ne : ¬ (V hdr).up = start a := by
          rw [e2]
          exact fun e' => na' (start_inj e' ▸ hb)
        rw [sw.other hdr (Ne.symm e1), k2 hdr xh.symm, ite_eq_right ne]
  have a2 : V2 (start a) = V (start a) := by rw [sw.other _ au, k2 _ ax]
  have kids2 : (V2 hdr).kid = (V hdr).kid := by
    by_cases e1 : u = hdr
    · have := (sw.top e1).2
      rw [e1] at this
      rw [this, k2 hdr xh.symm]
    · rw [sw.other hdr (Ne.symm e1), k2 hdr xh.symm]
  have dark2 : (V2 hdr).dark = false := by
    by_cases e1 : u = hdr
    · have := sw.dark
      rw [e1] at this
      rw [this, k2 hdr xh.symm, sh.dark]
    · rw [sw.other hdr (Ne.symm e1), k2 hdr xh.symm, sh.dark]
  have once : (pre ++ seq e [] a os ++ post).Nodup := o.whole ▸ E.once
  have hc : ∀ b ∈ pre ++ seq e [] a os ++ post, start b ∈ cs := fun b hb => E.node b (by rw [o.whole]; exact hb)
  obtain ⟨t2, c2⟩ := parts V2 cut
  refine .bind (.edge .left e t2 c2 E.header E.own once hc (by rw [a2]; exact hu) (by rw [a2]; exact h0) (by rw [a2]; exact hx)
    (by rw [kids2, sh.first, o.whole]; rfl) s fun V3 w1 w2 w3 w4 w5 => ?_)
  try dsimp only
  have cut3 := cut.header E.own xh w1 w2
  have a3 : V3 (start a) = V (start a) := (w1 _ (E.own a).symm).trans a2
  obtain ⟨t3, c3⟩ := parts V3 cut3
  refine .bind (.edge .right e t3 c3 E.header E.own once hc (by rw [a3]; exact hu) (by rw [a3]; exact h0) (by rw [a3]; exact hx)
    (by rw [show (V3 hdr).kid .right = (V2 hdr).kid .right from w5, kids2, sh.last, o.whole]; rfl) s fun V4 v1 v2 v3 v4 v5 => ?_)
  try dsimp only
  have a4 : V4 (start a) = V (start a) := (v1 _ (E.own a).symm).trans a3
  refine .pure ⟨?_, ?_, ?_, ?_⟩
  · rw [a4]
    exact gap V4 (cut3.header E.own xh v1 v2)
  · rw [show (V4 hdr).kid .left = (V3 hdr).kid .left from v5, w4, o.rest]
    rfl
  · rw [v4, o.rest]
    rfl
  · rw [v3, w3, dark2]
end

/-! ### Two nodes trade places -/

/-- `p` and `q` trade places. -/
def swap (p q w : Ptr) : Ptr := if w = p then q else if w = q then p else w

theorem swap_left (p q : Ptr) : swap p q p = q := by simp [swap]
theorem swap_right (p q : Ptr) : swap p q q = p := by
  unfold swap
  by_cases h : q = p <;> simp [h]
theorem swap_none {p q w : Ptr} (h1 : w ≠ p) (h2 : w ≠ q) : swap p q w = w := by simp [swap, h1, h2]
theorem swap_swap (p q w : Ptr) : swap p q (swap p q w) = w := by
  by_cases h1 : w = p
  · rw [h1, swap_left, swap_right]
  · by_cases h2 : w = q
    · rw [h2, swap_right, swap_left]
    · rw [swap_none h1 h2, swap_none h1 h2]
theorem swap_null (a b : Nat) : swap (start a) (start b) .null = .null := swap_none (start_ne a).symm (start_ne b).symm

def swapN (a b c : Nat) : Nat := if c = a then b else if c = b then a else c

theorem swapN_left (a b : Nat) : swapN a b a = b := by simp [swapN]
theorem swapN_right (a b : Nat) : swapN a b b = a := by
  unfold swapN
  by_cases h : b = a <;> simp [h]
theorem swapN_none {a b c : Nat} (h1 : c ≠ a) (h2 : c ≠ b) : swapN a b c = c := by simp [swapN, h1, h2]

theorem swap_start (a b c : Nat) : swap (start a) (start b) (start c) = start (swapN a b c) := by
  by_cases h1 : c = a
  · rw [h1, swap_left, swapN_left]
  · by_cases h2 : c = b
    · rw [h2, swap_right, swapN_right]
    · rw [swap_none (fun e => h1 (start_inj e)) (fun e => h2 (start_inj e)), swapN_none h1 h2]

theorem map_swapN {a b : Nat} : ∀ {l : List Nat}, a ∉ l → b ∉ l → l.map (swapN a b) = l
  | [], _, _ => rfl
  | c :: l, ha, hb => by
    simp only [List.mem_cons, not_or] at ha hb
    rw [List.map_cons, map_swapN ha.2 hb.2, swapN_none (Ne.symm ha.1) (Ne.symm hb.1)]

/-- The cells after `p` and `q` traded places. -/
def ren (p q : Ptr) (V : Ptr → Cell) (w : Ptr) : Cell :=
  ⟨(V (swap p q w)).dark, swap p q (V (swap p q w)).up, fun d => swap p q ((V (swap p q w)).kid d)⟩

theorem ren_at {p q w : Ptr} (V : Ptr → Cell) (h1 : w ≠ p) (h2 : w ≠ q) :
    ren p q V w = ⟨(V w).dark, swap p q (V w).up, fun d => swap p q ((V w).kid d)⟩ := by
  unfold ren
  rw [swap_none h1 h2]
theorem ren_left (p q : Ptr) (V : Ptr → Cell) :
    ren p q V p = ⟨(V q).dark, swap p q (V q).up, fun d => swap p q ((V q).kid d)⟩ := by
  unfold ren
  rw [swap_left]
theorem ren_right (p q : Ptr) (V : Ptr → Cell) :
    ren p q V q = ⟨(V p).dark, swap p q (V p).up, fun d => swap p q ((V p).kid d)⟩ := by
  unfold ren
  rw [swap_right]

theorem T.renamed (a b : Nat) {V : Ptr → Cell} {up x : Ptr} {ns : List Nat} {k : Nat} {c : Bool} (t : T V up x ns k c) :
    T (ren (start a) (start b) V) (swap (start a) (start b) up) (swap (start a) (start b) x) (ns.map (swapN a b)) k c := by
  induction t with
  | nil =>
    rw [swap_null]
    exact .nil
  | @node up x d h k ls rs ns c c1 c2 hx hu hc hl hr hb hn hk il ir =>
    have e : ren (start a) (start b) V (swap (start a) (start b) x) =
        ⟨(V x).dark, swap (start a) (start b) (V x).up, fun d => swap (start a) (start b) ((V x).kid d)⟩ := by
      unfold ren
      rw [swap_swap]
    exact .node (b := swapN a b d) (by rw [hx, swap_start]) (by rw [e, hu]) (by rw [e]; exact hc) (by rw [e]; exact il)
      (by rw [e]; exact ir) hb (by rw [hn, List.map_append, List.map_cons]) hk

theorem Cell.eq {c d : Cell} (h1 : c.dark = d.dark) (h2 : c.up = d.up) (h3 : ∀ f, c.kid f = d.kid f) : c = d := by
  obtain ⟨_, _, _⟩ := c
  obtain ⟨_, _, _⟩ := d
  obtain rfl : _ = _ := h1
  obtain rfl : _ = _ := h2
  obtain rfl : _ = _ := funext h3
  rfl

/-! ### The places around a node with two children and the next node -/

section
variable {V W : Ptr → Cell} {hdr : Ptr} {l1 l2 : List Nat} {a : Nat}

/-- The links of one node lead to different places. -/
theorem T.around {all : List Nat} {k b : Nat} (t : T V hdr (V hdr).up all k true) (once : all.Nodup) (own : ∀ b, hdr ≠ start b)
    (hb : b ∈ all) : start b ≠ (V (start b)).up ∧ ∀ d, (V (start b)).kid d ≠ start b ∧
      ((V (start b)).kid d ≠ .null → (V (start b)).kid d ≠ (V (start b)).up ∧ (V (start b)).kid d ≠ (V (start b)).kid d.other) := by
  obtain ⟨v, ns, pre, post, h, c, pd, t1, ctx, _, hall⟩ :=
    locate t hb (pre := []) (post := []) (pd := false) (.top rfl rfl rfl rfl rfl) (.inl rfl)
  rw [List.nil_append, List.append_nil] at hall
  have part : ∀ d, start b ≠ (V (start b)).up ∧ (V (start b)).kid d ≠ start b ∧
      ((V (start b)).kid d ≠ .null → (V (start b)).kid d ≠ (V (start b)).up ∧ (V (start b)).kid d ≠ (V (start b)).kid d.other) := by
    intro d
    obtain ⟨b', ks, os, _, _, _, hb', hu, _, near, far, _, hns, _⟩ := t1.inv (start_ne b) d
    obtain rfl := start_inj hb'
    subst hns hu
    have perm : List.Perm all (b :: (ks ++ (os ++ (pre ++ post)))) := by
      rw [← hall]
      exact List.perm_iff_count.2 fun z => by
        cases d <;> simp only [seq, List.count_append, List.count_cons] <;> omega
    obtain ⟨nb, nd⟩ := List.nodup_cons.1 (perm.nodup_iff.1 once)
    obtain ⟨_, _, nk⟩ := List.nodup_append.1 nd
    simp only [List.mem_append, not_or] at nb nk
    have up := ctx.up_mem
    refine ⟨?_, ?_, fun h0 => ?_⟩
    · rcases up with e | ⟨z, hz, e⟩ <;> rw [e]
      · exact (own b).symm
      · exact fun e' => absurd (start_inj e' ▸ hz) (by simpa using nb.2.2)
    · rcases near.root with e | ⟨z, hz, e⟩ <;> rw [e]
      · exact (start_ne b).symm
      · exact fun e' => nb.1 (start_inj e' ▸ hz)
    · obtain ⟨z, hz, e⟩ := near.root.resolve_left h0
      rw [e]
      constructor
      · rcases up with e1 | ⟨y, hy, e1⟩ <;> rw [e1]
        · exact (own z).symm
        · exact fun e' => nk z hz y (.inr (by simpa using hy)) (start_inj e')
      · rcases far.root with e1 | ⟨y, hy, e1⟩ <;> rw [e1]
        · exact start_ne z
        · exact fun e' => nk z hz y (.inl hy) (start_inj e')
  exact ⟨(part .left).1, fun d => (part d).2⟩

/-- The two subtrees of `a`, and what is around. -/
theorem T.split {k : Nat} (t : T V hdr (V hdr).up (l1 ++ a :: l2) k true) (once : (l1 ++ a :: l2).Nodup) :
    ∃ ls rs pre post h c c' h' pd, T V (start a) ((V (start a)).kid .left) ls h c ∧ T V (start a) ((V (start a)).kid .right) rs h c' ∧
      Ctx V hdr (V (start a)).up (start a) pre post h' pd ∧ l1 = pre ++ ls ∧ l2 = rs ++ post := by
  obtain ⟨v, ns, pre, post, h, c, pd, t1, ctx, _, hall⟩ :=
    locate t (a := a) (by simp) (pre := []) (post := []) (pd := false) (.top rfl rfl rfl rfl rfl) (.inl rfl)
  obtain ⟨b, ls, rs, h', c1, c2, hb, hu, _, tl, tr, _, hns, _⟩ := t1.inv (start_ne a) .left
  obtain rfl := start_inj hb
  subst hns hu
  obtain ⟨e1, e2⟩ := once_split once (l' := pre ++ ls) (r' := rs ++ post) (by
    rw [← List.append_nil (l1 ++ a :: l2), ← List.nil_append (l1 ++ a :: l2), ← hall]
    simp [seq])
  exact ⟨ls, rs, pre, post, h', c1, c2, h, pd, tl, tr, ctx, e1, e2⟩

/-- `z` has the children `l` and `r` and hangs below `u`. The next node is `y`, below `v`, and has only the child `x`. -/
structure Two (V : Ptr → Cell) (hdr z y l r u x v : Ptr) (all : List Nat) : Prop where
  zl : (V z).kid .left = l
  zr : (V z).kid .right = r
  zu : (V z).up = u
  yl : (V y).kid .left = .null
  yr : (V y).kid .right = x
  yu : (V y).up = v
  zh : z ≠ hdr
  yh : y ≠ hdr
  lh : l ≠ hdr
  rh : r ≠ hdr
  xh : x ≠ hdr
  vh : v ≠ hdr
  l0 : l ≠ .null
  r0 : r ≠ .null
  y0 : y ≠ .null
  yz : y ≠ z
  yl' : y ≠ l
  yu' : y ≠ u
  yv : y ≠ v
  yx : y ≠ x
  zl' : z ≠ l
  zr' : z ≠ r
  zu' : z ≠ u
  lr : l ≠ r
  xz : x ≠ z
  xu : x ≠ u
  xv : x ≠ .null → x ≠ v
  near : r = y → v = z
  far : r ≠ y → v ≠ z ∧ v ≠ u ∧ (V v).kid .left = y ∧ (V v).kid .right ≠ y
  low : (V l).up = z ∧ (V r).up = z ∧ (x ≠ .null → (V x).up = y)
  node : (∃ c ∈ all, l = start c) ∧ (∃ c ∈ all, r = start c) ∧ (x ≠ .null → ∃ c ∈ all, x = start c) ∧ ∃ c ∈ all, v = start c
  ups : ∀ c ∈ all, ((V (start c)).up = z → start c = l ∨ start c = r) ∧ ((V (start c)).up = y → start c = x)
  kids : ∀ c ∈ all, ∀ f, ((V (start c)).kid f = z → start c = u) ∧ ((V (start c)).kid f = y → start c = v)
  top : (V hdr).up ≠ y ∧ ((V hdr).up = z ↔ u = hdr)

theorem T.two {ls rs rest pre post : List Nat} {k h h' b : Nat} {c c' pd : Bool}
    (whole : T V hdr (V hdr).up (l1 ++ a :: l2) k true) (once : (l1 ++ a :: l2).Nodup) (own : ∀ b, hdr ≠ start b) (real : hdr ≠ .null)
    (tl : T V (start a) ((V (start a)).kid .left) ls h c) (tr : T V (start a) ((V (start a)).kid .right) rs h c')
    (ctx : Ctx V hdr (V (start a)).up (start a) pre post h' pd) (e1 : l1 = pre ++ ls) (e2 : l2 = rs ++ post)
    (hl : (V (start a)).kid .left ≠ .null) (hr : (V (start a)).kid .right ≠ .null) (hrs : rs = seq .left [] b rest)
    (y0 : (V (start b)).kid .left = .null)
    (hy : (V (start a)).kid .right = start b ∨ ∃ e ∈ rest, (V (start b)).up = start e ∧ (V (start e)).kid .left = start b) :
    Two V hdr (start a) (start b) ((V (start a)).kid .left) ((V (start a)).kid .right) (V (start a)).up ((V (start b)).kid .right)
        (V (start b)).up (l1 ++ a :: l2) ∧
      ∀ d ∈ pre ++ post, start d ≠ (V (start a)).kid .left ∧ start d ≠ (V (start a)).kid .right ∧ start d ≠ (V (start b)).kid .right ∧
        start d ≠ start b ∧ ((V (start a)).kid .right ≠ start b → start d ≠ (V (start b)).up) := by
  have perm : List.Perm (l1 ++ a :: l2) (a :: (ls ++ (rs ++ (pre ++ post)))) := by
    rw [e1, e2]
    exact List.perm_iff_count.2 fun z => by simp only [List.count_append, List.count_cons]; omega
  obtain ⟨na, nd⟩ := List.nodup_cons.1 (perm.nodup_iff.1 once)
  obtain ⟨_, nd, nl⟩ := List.nodup_append.1 nd
  obtain ⟨_, _, nr⟩ := List.nodup_append.1 nd
  have al : ∀ z ∈ ls, z ≠ a := fun z hz e => na (List.mem_append_left _ (e ▸ hz))
  have ar : ∀ z ∈ rs, z ≠ a := fun z hz e => na (List.mem_append_right _ (List.mem_append_left _ (e ▸ hz)))
  have ao : ∀ z ∈ pre ++ post, z ≠ a := fun z hz e => na (List.mem_append_right _ (List.mem_append_right _ (e ▸ hz)))
  have lr : ∀ z ∈ ls, ∀ y ∈ rs, z ≠ y := fun z hz y hy => nl z hz y (List.mem_append_left _ hy)
  have lo : ∀ z ∈ ls, ∀ y ∈ pre ++ post, z ≠ y := fun z hz y hy => nl z hz y (List.mem_append_right _ hy)
  have mem : ∀ z, z = a ∨ z ∈ ls ∨ z ∈ rs ∨ z ∈ pre ++ post → z ∈ l1 ++ a :: l2 := fun z hz => by
    rw [perm.mem_iff]
    simpa only [List.mem_cons, List.mem_append] using hz
  have bs : b ∈ rs := by rw [hrs]; simp [seq]
  have rest' : ∀ z ∈ rest, z ∈ rs := fun z hz => by rw [hrs]; simp [seq, hz]
  have df : ∀ {p q : Ptr} {c d : Nat}, p = start c → q = start d → c ≠ d → p ≠ q :=
    fun h1 h2 h e => h (start_inj (h1.symm.trans (e.trans h2)))
  have uo : ∀ {p : Ptr} {c : Nat}, p = start c → (∀ y ∈ pre ++ post, c ≠ y) → p ≠ (V (start a)).up := fun {p c} h1 h2 => by
    rcases ctx.up_mem with e | ⟨d, hd, e⟩
    · rw [h1, e]
      exact (own c).symm
    · exact df h1 e (h2 d hd)
  obtain ⟨cl, hcl, el⟩ := tl.root.resolve_left hl
  obtain ⟨cr, hcr, er⟩ := tr.root.resolve_left hr
  have links := whole.links
  have ab := whole.around once own (mem b (.inr (.inr (.inl bs))))
  have aa := whole.around once own (mem a (.inl rfl))
  have lb := tr.links b bs
  have ex : (V (start b)).kid .right = .null ∨ ∃ e ∈ rs, (V (start b)).kid .right = start e ∧ (V (start e)).up = start b := lb.1 .right
  have rup := tr.parent hr
  have near : (V (start a)).kid .right = start b → (V (start b)).up = start a := fun e => by rw [← e]; exact rup
  have far : (V (start a)).kid .right ≠ start b → ∃ e ∈ rs, (V (start b)).up = start e ∧ (V (start e)).kid .left = start b := fun e => by
    obtain ⟨z, hz, h⟩ := hy.resolve_left e
    exact ⟨z, rest' z hz, h⟩
  have ev : ∃ e ∈ l1 ++ a :: l2, (V (start b)).up = start e := by
    by_cases e : (V (start a)).kid .right = start b
    · exact ⟨a, mem a (.inl rfl), near e⟩
    · obtain ⟨z, hz, h, _⟩ := far e
      exact ⟨z, mem z (.inr (.inr (.inl hz))), h⟩
  have own' : ∀ {p : Ptr} {c : Nat}, p = start c → p ≠ hdr := fun h => h ▸ (own _).symm
  have xn : ∀ {q : Ptr}, q ≠ .null → (∀ e ∈ rs, start e ≠ q) → (V (start b)).kid .right ≠ q := fun {q} h1 h2 => by
    rcases ex with e | ⟨z, hz, e, _⟩ <;> rw [e]
    · exact h1.symm
    · exact h2 z hz
  have u0 : (V (start a)).up ≠ .null := by
    rcases ctx.up_mem with e | ⟨d, _, e⟩ <;> rw [e]
    · exact real
    · exact start_ne d
  refine ⟨{
    zl := rfl, zr := rfl, zu := rfl, yl := y0, yr := rfl, yu := rfl
    zh := (own a).symm, yh := (own b).symm, lh := own' el, rh := own' er
    xh := xn real fun e _ => (own e).symm
    vh := ev.elim fun e h => own' h.2
    l0 := hl, r0 := hr, y0 := start_ne b
    yz := df rfl rfl (ar b bs), yl' := df rfl el (lr cl hcl b bs).symm, yu' := uo rfl fun y hy => nr b bs y hy
    yv := ab.1, yx := (ab.2 .right).1.symm
    zl' := df rfl el (al cl hcl).symm, zr' := df rfl er (ar cr hcr).symm, zu' := aa.1
    lr := df el er (lr cl hcl cr hcr)
    xz := xn (start_ne a) fun e he => df rfl rfl (ar e he)
    xu := xn u0 fun e he => uo rfl fun y hy => nr e he y hy
    xv := fun h => ((ab.2 .right).2 h).1
    near := near
    far := fun h => ?_
    low := ⟨tl.parent hl, rup, fun h => ?_⟩
    node := ⟨⟨cl, mem cl (.inr (.inl hcl)), el⟩, ⟨cr, mem cr (.inr (.inr (.inl hcr))), er⟩, fun h => ?_, ev⟩
    ups := fun c hc => ⟨fun h => ?_, fun h => ?_⟩
    kids := fun c hc f => ⟨fun h => ?_, fun h => ?_⟩
    top := ⟨fun h => ?_, fun h => ?_, fun h => ?_⟩ }, fun d hd => ⟨?_, ?_, ?_, ?_, fun h => ?_⟩⟩
  · obtain ⟨e, he, h1, h2⟩ := far h
    have ae := (whole.around once own (mem e (.inr (.inr (.inl he))))).2 .left
    rw [h2] at ae
    rw [h1]
    exact ⟨df rfl rfl (ar e he), uo rfl fun y hy => nr e he y hy, h2, (ae.2 (start_ne b)).2.symm⟩
  · obtain ⟨z, _, h1, h2⟩ := ex.resolve_left h
    rw [h1]
    exact h2
  · obtain ⟨z, hz, h1, _⟩ := ex.resolve_left h
    exact ⟨z, mem z (.inr (.inr (.inl hz))), h1⟩
  · rcases (links c hc).2 with ⟨_, h1⟩ | ⟨e, _, h1, d, h2⟩
    · exact absurd (h1.symm.trans h) (own a)
    · rw [← h1, h] at h2
      cases d
      · exact .inl h2.symm
      · exact .inr h2.symm
  · rcases (links c hc).2 with ⟨_, h1⟩ | ⟨e, _, h1, d, h2⟩
    · exact absurd (h1.symm.trans h) (own b)
    · rw [← h1, h] at h2
      cases d
      · exact absurd (h2.symm.trans y0) (start_ne c)
      · exact h2.symm
  · rcases (links c hc).1 f with h1 | ⟨e, _, h1, h2⟩
    · exact absurd (h.symm.trans h1) (start_ne a)
    · rw [← h1, h] at h2
      exact h2.symm
  · rcases (links c hc).1 f with h1 | ⟨e, _, h1, h2⟩
    · exact absurd (h.symm.trans h1) (start_ne b)
    · rw [← h1, h] at h2
      exact h2.symm
  · rcases ctx.root with ⟨_, e⟩ | ⟨z, hz, e⟩
    · exact ar b bs (start_inj (h.symm.trans e))
    · exact nr b bs z hz (start_inj (h.symm.trans e))
  · rcases ctx.which own with ⟨e, _⟩ | ⟨_, _, z, hz, e⟩
    · exact e
    · exact absurd (start_inj (e.symm.trans h)) (ao z hz)
  · rcases ctx.which own with ⟨_, e⟩ | ⟨e, _⟩
    · exact e
    · exact absurd h e
  · exact df rfl el (lo cl hcl d hd).symm
  · exact df rfl er (nr cr hcr d hd).symm
  · exact (xn (start_ne d) fun e he => df rfl rfl (nr e he d hd)).symm
  · exact df rfl rfl (nr b bs d hd).symm
  · obtain ⟨e, he, h1, _⟩ := far h
    exact df rfl h1 (nr e he d hd).symm

/-! ### Cells, member by member -/

/-- The cells of `W` have the colours `D`, the parents `U` and the children `K`. -/
def Is (W : Ptr → Cell) (D : Ptr → Bool) (U : Ptr → Ptr) (K : Ptr → Side → Ptr) : Prop :=
  ∀ w, (W w).dark = D w ∧ (W w).up = U w ∧ ∀ f, (W w).kid f = K w f

section
variable {cs : List Ptr} {D : Ptr → Bool} {U : Ptr → Ptr} {K : Ptr → Side → Ptr} {x y v : Ptr}

theorem Is.self (V : Ptr → Cell) : Is V (fun w => (V w).dark) (fun w => (V w).up) fun w => (V w).kid :=
  fun _ => ⟨rfl, rfl, fun _ => rfl⟩

theorem Runs.up' (i : Is V D U K) (hx : x ∈ cs) {s : Site} {Q : Unit → (Ptr → Cell) → Prop}
    (q : ∀ W, Is W D (fun w => if w = x then v else U w) K → Q () W) : Runs cs V (StdTree.setParent x v s) Q :=
  .setParent hx (q _ fun w => by
    by_cases h : w = x
    · rw [h, put_self]
      exact ⟨(i x).1, by simp, (i x).2.2⟩
    · rw [put_other h]
      exact ⟨(i w).1, by simpa [h] using (i w).2.1, (i w).2.2⟩)

theorem Runs.kid' (i : Is V D U K) (hx : x ∈ cs) {d : Side} {s : Site} {Q : Unit → (Ptr → Cell) → Prop}
    (q : ∀ W, Is W D U (fun w f => if w = x ∧ f = d then v else K w f) → Q () W) : Runs cs V (StdTree.setChild d x v s) Q :=
  .setChild hx (q _ fun w => by
    by_cases h : w = x
    · rw [h, put_self]
      refine ⟨(i x).1, (i x).2.1, fun f => ?_⟩
      have := (i x).2.2 f
      by_cases h' : f = d <;> simp [h', this]
    · rw [put_other h]
      exact ⟨(i w).1, (i w).2.1, fun f => by simpa [h] using (i w).2.2 f⟩)

theorem Runs.dark' (i : Is V D U K) (hx : x ∈ cs) {k : Bool} {s : Site} {Q : Unit → (Ptr → Cell) → Prop}
    (q : ∀ W, Is W (fun w => if w = x then k else D w) U K → Q () W) : Runs cs V (StdTree.setColor x (paint k) s) Q :=
  .setDark hx (q _ fun w => by
    by_cases h : w = x
    · rw [h, put_self]
      exact ⟨by simp, (i x).2⟩
    · rw [put_other h]
      exact ⟨by simpa [h] using (i w).1, (i w).2⟩)

/-- `x` hangs below the parent of `y`, if there is an `x`. -/
theorem hang_up (i : Is V D U K) (hy : y ∈ cs) (hx : x = .null ∨ x ∈ cs) (yu : U y = v) (s : Site) {Q : Unit → (Ptr → Cell) → Prop}
    (q : ∀ W, Is W D (fun w => if w = x ∧ x ≠ .null then v else U w) K → Q () W) :
    Runs cs V (if x.isNull then pure () else StdTree.parent y s >>= fun q => StdTree.setParent x q s) Q := by
  by_cases h : x = .null
  · rw [h, null_is]
    simp only [ite_true]
    exact .pure (q V (by simpa [h] using i))
  · rw [isNull_of h]
    simp only [Bool.false_eq_true, ite_false]
    step .parent hy
    rw [(i y).2.1, yu]
    exact .up' i (hx.resolve_left h) fun W j => q W (by simpa [h] using j)

theorem Swap.is {u : Ptr} (sw : Swap V W hdr u x y) (i : Is V D U K) : Is W D (fun w => if w = hdr ∧ u = hdr then y else U w)
    (fun w f => if w = u ∧ u ≠ hdr ∧ K w f = x then y else K w f) := fun w => by
  by_cases h : w = u
  · rw [h]
    by_cases h' : u = hdr
    · obtain ⟨t1, t2⟩ := sw.top h'
      exact ⟨sw.dark.trans (i u).1, by rw [t1]; simp [h'], fun f => by rw [t2, (i u).2.2]; simp [h']⟩
    · obtain ⟨n1, n2⟩ := sw.node h'
      exact ⟨sw.dark.trans (i u).1, by rw [n1, (i u).2.1]; simp [h'], fun f => by rw [n2, (i u).2.2]; simp [h']⟩
  · have no : ¬ (w = hdr ∧ u = hdr) := fun e => h (e.1.trans e.2.symm)
    rw [sw.other w h]
    refine ⟨(i w).1, ?_, fun f => ?_⟩
    · show _ = if w = hdr ∧ u = hdr then y else U w
      rw [(i w).2.1, ite_eq_right no]
    · show _ = if w = u ∧ u ≠ hdr ∧ K w f = x then y else K w f
      rw [(i w).2.2, ite_eq_right fun e => h e.1]

theorem Runs.swapIn {all pre post : List Nat} {h : Nat} {pd : Bool} {z u p : Ptr} (E : Env hdr cs all) (i : Is V D U K)
    (ctx : Ctx V hdr u z pre post h pd) (hz : z = start a) (hzc : z ∈ cs) (hyc : y ∈ cs) (ha : a ∉ pre ++ post)
    (hall : ∀ b ∈ pre ++ post, b ∈ all) (np : (pre ++ post).Nodup) (zu : U z = u) (zh : z ≠ hdr) (yz : y ≠ z) (s : Site)
    {Q : Ptr × Ptr → (Ptr → Cell) → Prop}
    (q : ∀ W, Is W (fun w => if w = z then D y else if w = y then D z else D w)
        (fun w => if w = y then u else if w = hdr ∧ u = hdr then y else U w)
        (fun w f => if w = u ∧ u ≠ hdr ∧ K w f = z then y else K w f) → Q (x, p) W) : Runs cs V (swapIn z x y p hdr s) Q := by
  unfold CxxMaps.swapIn
  refine .bind (.replace E ctx hz hzc ha hall np ((i z).2.1.trans zu) .left s fun V1 _ sw => ?_)
  try dsimp only
  have i1 := sw.is i
  step .parent hzc
  rw [show (V1 z).up = u from (i1 z).2.1.trans (by simp [zh, zu])]
  refine .bind (.up' i1 hyc fun V2 i2 => ?_)
  try dsimp only
  step .color hyc
  step .color hzc
  refine .bind (.dark' i2 hyc fun V3 i3 => ?_)
  try dsimp only
  refine .bind (.dark' i3 hzc fun V4 i4 => ?_)
  try dsimp only
  refine .pure (q V4 fun w => ?_)
  obtain ⟨d, e, f⟩ := i4 w
  exact ⟨d.trans (by simp only [(i2 y).1, (i2 z).1]), e, f⟩
end

/-! ### The result is the renamed tree without its hole -/

section
variable {z y l r u x v : Ptr} {all all' : List Nat}

/-- What the header and the node taken out have in the end. -/
structure Rest (V W : Ptr → Cell) (hdr z y : Ptr) : Prop where
  out : (W z).dark = (V y).dark
  kid : (W hdr).kid = (V hdr).kid
  dark : (W hdr).dark = (V hdr).dark

/-- `y` is the right child of `z`. -/
theorem Two.near_cut (f : Two V hdr z y l y u x z all) (own : ∀ b, hdr ≠ start b) (sub : ∀ c ∈ all', c ∈ all ∧ start c ≠ z)
    (i : Is W (fun w => if w = z then (V y).dark else if w = y then (V z).dark else (V w).dark)
      (fun w => if w = y then u else if w = hdr ∧ u = hdr then y else if w = l then y else (V w).up)
      (fun w g => if w = u ∧ u ≠ hdr ∧ (if w = y ∧ g = Side.left then l else (V w).kid g) = z then y
        else if w = y ∧ g = Side.left then l else (V w).kid g)) :
    Cut (ren z y V) W hdr z x y all' ∧ Rest V W hdr z y := by
  obtain ⟨zl, zr, zu, yl, yr, yu, zh, yh, lh, rh, xh, vh, l0, r0, y0, yz, yl', yu', yv, yx, zl', zr', zu', lr, xz, xu, xv, _, _,
    ⟨lz, _, xy⟩, ⟨_, _, xn, _⟩, ups, kids, t1, t2⟩ := f
  have dk : ∀ w, w ≠ z → w ≠ y → (W w).dark = (V w).dark := fun w h1 h2 => (i w).1.trans (by simp [h1, h2])
  have kd : ∀ c ∈ all, start c ≠ z → start c ≠ y → ∀ g, (W (start c)).kid g = swap z y ((V (start c)).kid g) := by
    intro c hc h1 h2 g
    obtain ⟨k1, k2⟩ := kids c hc g
    have h3 := (own c).symm
    refine ((i (start c)).2.2 g).trans ?_
    generalize start c = w at h1 h2 h3 k1 k2 ⊢
    simp only [swap]
    grind
  refine ⟨⟨fun c hc h0 h2 => ?_, fun h => ?_, fun _ => ?_, ?_⟩, ?_, ?_, ?_⟩
  · obtain ⟨m, h1⟩ := sub c hc
    rw [ren_at V h1 h2]
    refine Cell.eq (dk _ h1 h2) ((i _).2.1.trans ?_) (kd c m h1 h2)
    obtain ⟨u1, u2⟩ := ups c m
    have h3 := (own c).symm
    generalize start c = w at h0 h1 h2 h3 u1 u2 ⊢
    simp only [swap]
    grind
  · obtain ⟨c, hc, rfl⟩ := xn h
    refine Cell.eq ?_ ?_ fun g => ?_
    · show _ = (ren z y V (start c)).dark
      rw [ren_at V xz yx.symm]
      exact dk _ xz yx.symm
    · refine (i _).2.1.trans ?_
      have := xy h
      simp only []
      grind
    · show _ = (ren z y V (start c)).kid g
      rw [ren_at V xz yx.symm]
      exact kd c hc xz yx.symm g
  · obtain ⟨i1, i2, i3⟩ := i y
    rw [ren_right]
    refine ⟨i1.trans (by simp [yz]), i2.trans ?_, fun g => (i3 g).trans ?_⟩
    · simp only [swap]
      grind
    · simp only [swap]
      cases g <;> grind
  · rw [ren_at V zh.symm yh.symm]
    refine (i hdr).2.1.trans ?_
    simp only [swap]
    grind
  · exact (i z).1.trans (by simp)
  · exact funext fun g => ((i hdr).2.2 g).trans (by grind)
  · exact (i hdr).1.trans (by simp [zh.symm, yh.symm])

/-- `y` is further down, below `v`. -/
theorem Two.far_cut (f : Two V hdr z y l r u x v all) (e : r ≠ y) (own : ∀ b, hdr ≠ start b)
    (sub : ∀ c ∈ all', c ∈ all ∧ start c ≠ z)
    (i : Is W (fun w => if w = z then (V y).dark else if w = y then (V z).dark else (V w).dark)
      (fun w => if w = y then u else if w = hdr ∧ u = hdr then y else if w = r then y else
        if w = x ∧ x ≠ .null then v else if w = l then y else (V w).up)
      (fun w g => if w = u ∧ u ≠ hdr ∧ (if w = y ∧ g = Side.right then r else if w = v ∧ g = Side.left then x else
          if w = y ∧ g = Side.left then l else (V w).kid g) = z then y
        else if w = y ∧ g = Side.right then r else if w = v ∧ g = Side.left then x else
          if w = y ∧ g = Side.left then l else (V w).kid g)) :
    Cut (ren z y V) W hdr z x v all' ∧ Rest V W hdr z y := by
  obtain ⟨zl, zr, zu, yl, yr, yu, zh, yh, lh, rh, xh, vh, l0, r0, y0, yz, yl', yu', yv, yx, zl', zr', zu', lr, xz, xu, xv, _, far,
    ⟨lz, rz, xy⟩, ⟨_, _, xn, vn⟩, ups, kids, t1, t2⟩ := f
  obtain ⟨vz, vu, vl, vr⟩ := far e
  have dk : ∀ w, w ≠ z → w ≠ y → (W w).dark = (V w).dark := fun w h1 h2 => (i w).1.trans (by simp [h1, h2])
  have kd : ∀ c ∈ all, start c ≠ z → start c ≠ y → start c ≠ v →
      ∀ g, (W (start c)).kid g = swap z y ((V (start c)).kid g) := by
    intro c hc h1 h2 h4 g
    obtain ⟨k1, k2⟩ := kids c hc g
    have h3 := (own c).symm
    refine ((i (start c)).2.2 g).trans ?_
    generalize start c = w at h1 h2 h3 h4 k1 k2 ⊢
    simp only [swap]
    grind
  have ups' : ∀ c ∈ all, start c ≠ z → start c ≠ y → start c ≠ x → (W (start c)).up = swap z y (V (start c)).up := by
    intro c hc h1 h2 h0
    obtain ⟨u1, u2⟩ := ups c hc
    have h3 := (own c).symm
    refine (i _).2.1.trans ?_
    generalize start c = w at h0 h1 h2 h3 u1 u2 ⊢
    simp only [swap]
    grind
  refine ⟨⟨fun c hc h0 h4 => ?_, fun h => ?_, fun _ => ?_, ?_⟩, ?_, ?_, ?_⟩
  · obtain ⟨m, h1⟩ := sub c hc
    by_cases h2 : start c = y
    · rw [h2, ren_right]
      obtain ⟨i1, i2, i3⟩ := i y
      refine Cell.eq (i1.trans (by simp [yz])) (i2.trans ?_) fun g => (i3 g).trans ?_
      · simp only [swap]
        grind
      · simp only [swap]
        cases g <;> grind
    · rw [ren_at V h1 h2]
      exact Cell.eq (dk _ h1 h2) (ups' c m h1 h2 h0) (kd c m h1 h2 h4)
  · obtain ⟨c, hc, rfl⟩ := xn h
    refine Cell.eq ?_ ?_ fun g => ?_
    · show _ = (ren z y V (start c)).dark
      rw [ren_at V xz yx.symm]
      exact dk _ xz yx.symm
    · refine (i _).2.1.trans ?_
      have := xy h
      simp only []
      grind
    · show _ = (ren z y V (start c)).kid g
      rw [ren_at V xz yx.symm]
      exact kd c hc xz yx.symm (xv h) g
  · obtain ⟨c, hc, rfl⟩ := vn
    rw [ren_at V vz yv.symm]
    refine ⟨dk _ vz yv.symm, ups' c hc vz yv.symm fun e' => xv (e' ▸ start_ne c) e'.symm, fun g => ((i _).2.2 g).trans ?_⟩
    obtain ⟨k1, _⟩ := kids c hc g
    simp only [swap]
    cases g <;> grind
  · rw [ren_at V zh.symm yh.symm]
    refine (i hdr).2.1.trans ?_
    simp only [swap]
    grind
  · exact (i z).1.trans (by simp)
  · exact funext fun g => ((i hdr).2.2 g).trans (by grind)
  · exact (i hdr).1.trans (by simp [zh.symm, yh.symm])
end

theorem Cut.taken {b : Nat} {x p : Ptr} (cut : Cut (ren (start a) (start b) V) W hdr (start a) x p (l1 ++ b :: l2))
    (once : (l1 ++ a :: b :: l2).Nodup) (own : ∀ b, hdr ≠ start b) (sh : Rooted V hdr (l1 ++ a :: b :: l2))
    (h0 : (V (start b)).kid .left = .null) (hx : swap (start a) (start b) ((V (start b)).kid .right) = x)
    (hp : swap (start a) (start b) (V (start b)).up = p) (hr : Rest V W hdr (start a) (start b)) (hl : l1 ≠ []) :
    Taken W hdr a (l1 ++ b :: l2) x p := by
  have p1 : List.Perm (l1 ++ a :: b :: l2) (a :: b :: (l1 ++ l2)) := List.perm_iff_count.2 fun z => by
    simp only [List.count_append, List.count_cons]
    omega
  have p2 : List.Perm (l1 ++ a :: b :: l2) ((l1 ++ [b]) ++ a :: l2) := List.perm_iff_count.2 fun z => by
    simp only [List.count_append, List.count_cons, List.count_nil]
    omega
  have nd := p1.nodup_iff.1 once
  simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or] at nd
  have names : (l1 ++ a :: b :: l2).map (swapN a b) = (l1 ++ [b]) ++ a :: l2 := by
    rw [List.map_append, List.map_cons, List.map_cons, map_swapN nd.1.2.1 nd.2.1.1, map_swapN nd.1.2.2 nd.2.1.2, swapN_left,
      swapN_right]
    simp
  obtain ⟨k, t⟩ := sh.tree
  have t' := t.renamed a b
  rw [swap_none (own a) (own b), names, show swap (start a) (start b) (V hdr).up = (ren (start a) (start b) V hdr).up by
    rw [ren_at V (own a) (own b)]] at t'
  have h0' : (ren (start a) (start b) V (start a)).kid .left = .null := by
    rw [ren_left]
    show swap _ _ ((V (start b)).kid .left) = _
    rw [h0, swap_null]
  obtain ⟨pre, os, post, h, c, pd, o⟩ := T.opened t' (p2.nodup_iff.1 once) .left h0'
  have el : (l1 ++ [b]) ++ l2 = l1 ++ b :: l2 := by simp
  have hx' : (ren (start a) (start b) V (start a)).kid Side.left.other = x := by
    rw [ren_left]
    exact hx
  have hp' : (ren (start a) (start b) V (start a)).up = p := by
    rw [ren_left]
    exact hp
  have hd' : (ren (start a) (start b) V (start a)).dark = (W (start a)).dark := by
    rw [ren_left]
    exact hr.out.symm
  have g := Cut.gap (W := W) o (p2.nodup_iff.1 once) own (by rw [hx', hp', el]; exact cut)
  rw [hx', hp', hd', el] at g
  refine ⟨g, ?_, ?_, by rw [hr.dark, sh.dark]⟩
  · rw [hr.kid, sh.first]
    cases l1 with
    | nil => exact absurd rfl hl
    | cons => rfl
  · rw [hr.kid, sh.last]
    simp only [List.getLast?_append, List.getLast?_cons_cons]

theorem Runs.takeTwo {cs : List Ptr} (E : Env hdr cs (l1 ++ a :: l2)) (sh : Rooted V hdr (l1 ++ a :: l2))
    (hl : (V (start a)).kid .left ≠ .null) (hr : (V (start a)).kid .right ≠ .null) (s : Site) :
    Runs cs V (takeTwo (start a) ((V (start a)).kid .left) ((V (start a)).kid .right) hdr s) fun r W =>
      Taken W hdr a (l1 ++ l2) r.1 r.2 := by
  obtain ⟨k0, whole⟩ := sh.tree
  obtain ⟨ls, rs, pre, post, h, c, c', h', pd, tl, tr, ctx, e1, e2⟩ := whole.split E.once
  have perm : List.Perm (l1 ++ a :: l2) (a :: (ls ++ (rs ++ (pre ++ post)))) := by
    rw [e1, e2]
    exact List.perm_iff_count.2 fun z => by simp only [List.count_append, List.count_cons]; omega
  obtain ⟨na, nd⟩ := List.nodup_cons.1 (perm.nodup_iff.1 E.once)
  obtain ⟨_, nd, _⟩ := List.nodup_append.1 nd
  obtain ⟨nr, np, _⟩ := List.nodup_append.1 nd
  have na' : a ∉ pre ++ post := fun h => na (List.mem_append_right _ (List.mem_append_right _ h))
  have hall : ∀ z ∈ pre ++ post, z ∈ l1 ++ a :: l2 := fun z hz => by
    rw [perm.mem_iff]
    exact List.mem_cons_of_mem _ (List.mem_append_right _ (List.mem_append_right _ hz))
  have mem : ∀ z ∈ rs, start z ∈ cs := fun z hz => E.node z (by rw [e2]; simp [hz])
  have ac : start a ∈ cs := E.node a (by simp)
  have l1n : l1 ≠ [] := by
    obtain ⟨z, hz, _⟩ := tl.root.resolve_left hl
    rw [e1]
    intro e
    rw [(List.append_eq_nil_iff.1 e).2] at hz
    cases hz
  unfold CxxMaps.takeTwo
  refine .bind (.furthest .left tr hr nr mem s fun b rest hrs y0 hy => ?_)
  try dsimp only
  obtain ⟨f, away⟩ := T.two whole E.once E.own E.real tl tr ctx e1 e2 hl hr hrs y0 hy
  have bc : start b ∈ cs := mem b (by rw [hrs]; simp [seq])
  have el : l2 = b :: (rest ++ post) := by
    rw [e2, hrs]
    rfl
  have sub : ∀ z ∈ l1 ++ l2, z ∈ l1 ++ a :: l2 ∧ start z ≠ start a := fun z hz => by
    refine ⟨by simp only [List.mem_append, List.mem_cons] at hz ⊢; exact hz.imp id .inr, fun e => ?_⟩
    have p : List.Perm (l1 ++ a :: l2) (a :: (l1 ++ l2)) := List.perm_middle
    exact (List.nodup_cons.1 (p.nodup_iff.1 E.once)).1 (start_inj e ▸ hz)
  clear hy tl tr perm
  generalize (V (start a)).kid .left = l at f away ⊢
  generalize (V (start a)).kid .right = r at f away ⊢
  generalize (V (start a)).up = u at f away ctx
  have xe := f.yr
  generalize hx : (V (start b)).kid .right = x at f away xe
  have ve := f.yu
  generalize hv : (V (start b)).up = v at f away ve
  obtain ⟨⟨cl, hcl, le⟩, ⟨cr, hcr, re⟩, xn, ⟨cv, hcv, vn⟩⟩ := f.node
  have lc : l ∈ cs := le ▸ E.node cl hcl
  have rc : r ∈ cs := re ▸ E.node cr hcr
  have vc : v ∈ cs := vn ▸ E.node cv hcv
  have xc : x = .null ∨ x ∈ cs := by
    by_cases h : x = .null
    · exact .inl h
    · obtain ⟨z, hz, e⟩ := xn h
      exact .inr (e ▸ E.node z hz)
  step .child bc
  rw [hx]
  refine .bind (.up' (.self V) lc fun V1 i1 => ?_)
  try dsimp only
  step .child ac
  rw [show (V1 (start a)).kid .left = l from ((i1 _).2.2 _).trans f.zl]
  refine .bind (.kid' i1 bc fun V2 i2 => ?_)
  try dsimp only
  step .child ac
  rw [show (V2 (start a)).kid .right = r from ((i2 _).2.2 _).trans (by simp [f.zr])]
  step .eq (.inr bc) (.inr rc)
  by_cases near : r = start b
  · obtain rfl : v = start a := f.near near
    subst near
    simp only [decide_true, ite_true]
    refine .swapIn E i2 (ctx.same (fun d hd => ?_) ?_) rfl ac bc na' hall np (by simp [f.zl', f.zu]) f.zh f.yz s fun W i => ?_
    · obtain ⟨d1, d2, d3, d4, _⟩ := away d hd
      exact Cell.eq (i2 _).1 ((i2 _).2.1.trans (by simp [d1])) fun g => ((i2 _).2.2 g).trans (by simp [d4])
    · exact (i2 hdr).2.1.trans (by simp [f.lh.symm])
    · obtain ⟨cut, rs'⟩ := f.near_cut E.own sub i
      have rx := swap_none f.xz f.yx.symm
      subst el
      exact cut.taken E.once E.own sh y0 (by rw [hx]; exact rx) (by rw [hv]; exact swap_left _ _) rs' l1n
  · rw [decide_eq_false (fun e => near e.symm)]
    simp only [Bool.false_eq_true, ite_false]
    obtain ⟨vz, vu, vl, vr⟩ := f.far near
    step .parent bc
    rw [show (V2 (start b)).up = v from (i2 _).2.1.trans (by simp [f.yl', f.yu])]
    refine .bind (hang_up (v := v) i2 bc xc (by simp [f.yl', f.yu]) s fun V3 i3 => ?_)
    try dsimp only
    step .parent bc
    rw [show (V3 (start b)).up = v from (i3 _).2.1.trans (by simp [f.yx, f.yl', f.yu])]
    refine .bind (.kid' i3 vc fun V4 i4 => ?_)
    try dsimp only
    step .child ac
    rw [show (V4 (start a)).kid .right = r from ((i4 _).2.2 _).trans (by simp [f.zr])]
    refine .bind (.kid' i4 bc fun V5 i5 => ?_)
    try dsimp only
    step .child ac
    rw [show (V5 (start a)).kid .right = r from ((i5 _).2.2 _).trans (by simp [f.yz.symm, f.zr])]
    refine .bind (.up' i5 rc fun V6 i6 => ?_)
    try dsimp only
    refine .swapIn E i6 (ctx.same (fun d hd => ?_) ?_) rfl ac bc na' hall np (by simp [f.zr', f.xz.symm, f.zl', f.zu]) f.zh f.yz s
      fun W i => ?_
    · obtain ⟨d1, d2, d3, d4, d5⟩ := away d hd
      exact Cell.eq (i6 _).1 ((i6 _).2.1.trans (by simp [d1, d2, d3])) fun g => ((i6 _).2.2 g).trans (by simp [d4, d5 near])
    · exact (i6 hdr).2.1.trans (by simp [f.lh.symm, f.rh.symm, f.xh.symm])
    · obtain ⟨cut, rs'⟩ := f.far_cut near E.own sub i
      have rx := swap_none f.xz f.yx.symm
      have rv := swap_none vz f.yv.symm
      subst el
      exact cut.taken E.once E.own sh y0 (by rw [hx]; exact rx) (by rw [hv]; exact rv) rs' l1n

/-! ### The whole operation -/

theorem Runs.takeOut {cs : List Ptr} (E : Env hdr cs (l1 ++ a :: l2)) (sh : Rooted V hdr (l1 ++ a :: l2)) (s : Site) :
    Runs cs V (StdTree.takeOut (start a) hdr s) fun r W => Taken W hdr a (l1 ++ l2) r.1 r.2 := by
  have ac : start a ∈ cs := E.node a (by simp)
  obtain ⟨k, t⟩ := sh.tree
  rw [takeOut_eq]
  step .child ac
  step .child ac
  by_cases hl : (V (start a)).kid .left = .null
  · obtain ⟨pre, os, post, h, c, pd, o⟩ := t.opened E.once .left hl
    have done := Runs.takeOne E sh o hl s
    rw [hl, null_is]
    simp only [Bool.true_or, ite_true]
    exact done
  · rw [isNull_of hl]
    by_cases hr : (V (start a)).kid .right = .null
    · obtain ⟨pre, os, post, h, c, pd, o⟩ := t.opened E.once .right hr
      have done := Runs.takeOne E sh o hr s
      rw [hr, null_is]
      simp only [Bool.or_true, Bool.false_eq_true, ite_true, ite_false]
      exact done
    · rw [isNull_of hr]
      simp only [Bool.or_false, Bool.false_eq_true, ite_false]
      exact .takeTwo E sh hl hr s

/-- Erasing the node `a` leaves a red-black tree with the other nodes in the same order. -/
theorem Runs.erase {cs : List Ptr} (E : Env hdr cs (l1 ++ a :: l2)) (sh : Rooted V hdr (l1 ++ a :: l2)) (s : Site) :
    Runs cs V (StdTree.rebalanceForErase (start a) hdr s) fun r W => r = start a ∧ Rooted W hdr (l1 ++ l2) := by
  have ac : start a ∈ cs := E.node a (by simp)
  have p : List.Perm (l1 ++ a :: l2) (a :: (l1 ++ l2)) := List.perm_middle
  have once := p.nodup_iff.1 E.once
  have E' : Env hdr cs (l1 ++ l2) := ⟨(List.nodup_cons.1 once).2, E.real, E.own, E.header, fun b hb => E.node b (by
    rw [p.mem_iff]
    exact List.mem_cons_of_mem _ hb)⟩
  rw [erase_eq]
  refine .bind (.mono (.takeOut E sh s) fun r W tk => ?_)
  try dsimp only
  step .color ac
  rw [paint_ne]
  cases hk : (W (start a)).dark with
  | false =>
    simp only [Bool.false_eq_true, ite_false]
    refine .bind (.pure ?_)
    exact .pure ⟨rfl, tk.gap.red hk, tk.first, tk.last, tk.dark⟩
  | true =>
    simp only [ite_true]
    obtain ⟨pre, os, post, h, c, pd, t, ctx, hall⟩ := tk.gap.black hk
    refine .bind (.mono (.refill E' once ac t.loose ctx hall) fun _ W' fx => ?_)
    exact .pure ⟨rfl, fx.tree, by rw [fx.kid]; exact tk.first, by rw [fx.kid]; exact tk.last, by rw [fx.dark]; exact tk.dark⟩
end

end CxxMaps
