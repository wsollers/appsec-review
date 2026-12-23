import AppsecReviewProof.Maps.Recolor
/-! The colours after a node was taken out. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)
open Rules

/-! ### The loop in a form without shared continuations -/

/-- `w`, the child of `p` opposite to side `d`, takes the place and the colour of `p`. -/
def lift (d : Side) (x p w hdr : Ptr) (s : Site) : M Ptr :=
  StdTree.color p s >>= fun c => StdTree.setColor w c s >>= fun _ => StdTree.setColor p StdTree.black s >>= fun _ =>
    StdTree.child d.other w s >>= fun o => (if o.isNull then pure () else StdTree.setColor o StdTree.black s) >>= fun _ =>
      StdTree.rotate d p hdr s >>= fun _ => pure x

/-- What the loop does at `x`, the child of `p` on side `d`, if the other child `w` is black. -/
def refillAt (next : Ptr × Ptr → M Ptr) (d : Side) (x p w hdr : Ptr) (s : Site) : M Ptr :=
  StdTree.child d w s >>= fun n => StdTree.isBlack n s >>= fun near => StdTree.child d.other w s >>= fun o =>
    StdTree.isBlack o s >>= fun far =>
      if near && far then StdTree.setColor w StdTree.red s >>= fun _ => StdTree.parent p s >>= fun g => next (p, g)
      else if far then
        StdTree.child d w s >>= fun n => StdTree.setColor n StdTree.black s >>= fun _ =>
          StdTree.setColor w StdTree.red s >>= fun _ => StdTree.rotate d.other w hdr s >>= fun _ =>
            StdTree.child d.other p s >>= fun w => lift d x p w hdr s
      else lift d x p w hdr s

def refillBelow (next : Ptr × Ptr → M Ptr) (d : Side) (x p hdr : Ptr) (s : Site) : M Ptr :=
  StdTree.child d.other p s >>= fun w => StdTree.color w s >>= fun c =>
    if c == StdTree.red then
      StdTree.setColor w StdTree.black s >>= fun _ => StdTree.setColor p StdTree.red s >>= fun _ =>
        StdTree.rotate d p hdr s >>= fun _ => StdTree.child d.other p s >>= fun w => refillAt next d x p w hdr s
    else refillAt next d x p w hdr s

def refillStep (hdr : Ptr) (s : Site) (next : Ptr × Ptr → M Ptr) (v : Ptr × Ptr) : M Ptr :=
  StdTree.parent hdr s >>= fun r => ptrEq v.1 r s >>= fun e =>
    if e then pure v.1
    else StdTree.isBlack v.1 s >>= fun b =>
      if b then
        StdTree.child .left v.2 s >>= fun l => ptrEq v.1 l s >>= fun e =>
          refillBelow next (if e then .left else .right) v.1 v.2 hdr s
      else pure v.1

theorem refill_eq (x p hdr : Ptr) (s : Site) : StdTree.refill x p hdr s = (StdTree.nodes >>= fun n =>
    M.loop (refillStep hdr s) n (x, p) >>= fun x => if x.isNull then pure () else StdTree.setColor x StdTree.black s) := by
  unfold StdTree.refill
  refine bind_congr fun n => bind_congr2 (loop_congr (fun next v => ?_) n (x, p)) fun r => ?_
  · obtain ⟨x, p⟩ := v
    unfold refillStep
    refine bind_congr fun r => bind_congr fun e => ?_
    cases e
    · refine bind_congr fun b => ?_
      cases b
      · rfl
      · refine bind_congr fun l => bind_congr fun e => ?_
        generalize (if e = true then Side.left else Side.right) = d
        unfold refillBelow
        refine bind_congr fun w => bind_congr fun c => ?_
        try dsimp only
        cases c == StdTree.red
        · simp only [Bool.false_eq_true, ite_false]
          refine (pure_congr (g := fun w => refillAt next d x p w hdr s) ?_).trans rfl
          unfold refillAt
          refine bind_congr fun n => bind_congr fun near => bind_congr fun o => bind_congr fun far => ?_
          cases near <;> cases far <;>
            simp only [Bool.and_self, Bool.and_true, Bool.and_false, Bool.false_eq_true, ite_true, ite_false, lift, bind_assoc3,
              M.pure_bind'] <;>
            (repeat' (refine bind_congr fun _ => ?_)) <;> (rename_i o; cases o.isNull <;> rfl)
        · simp only [ite_true]
          refine bind_congr fun _ => bind_congr fun _ => bind_congr fun _ => bind_congr fun w => ?_
          unfold refillAt
          refine bind_congr fun n => bind_congr fun near => bind_congr fun o => bind_congr fun far => ?_
          cases near <;> cases far <;>
            simp only [Bool.and_self, Bool.and_true, Bool.and_false, Bool.false_eq_true, ite_true, ite_false, lift, bind_assoc3,
              M.pure_bind'] <;>
            (repeat' (refine bind_congr fun _ => ?_)) <;> (rename_i o; cases o.isNull <;> rfl)
    · rfl
  · cases r.isNull <;> rfl

/-! ### A tree whose root may be red below or above a red node -/

@[scoped simp] theorem paint_black (k : Bool) : (paint k == StdTree.black) = k := by cases k <;> decide

theorem Runs.setDark {cs : List Ptr} {V : Ptr → Cell} {x : Ptr} {k : Bool} {s : Site} {Q : Unit → (Ptr → Cell) → Prop}
    (hx : x ∈ cs) (q : Q () (put' V x { V x with dark := k })) : Runs cs V (StdTree.setColor x (paint k) s) Q :=
  .write hx (fun _ h => h.setDark (k := k) (by cases k <;> decide) s) q

/-- No node counts as black. -/
theorem Runs.isBlack {cs : List Ptr} {V : Ptr → Cell} {x : Ptr} {c : Bool} {s : Site} {Q : Bool → (Ptr → Cell) → Prop}
    (h : x = .null ∧ c = true ∨ x ≠ .null ∧ x ∈ cs ∧ (V x).dark = c) (q : Q c V) : Runs cs V (StdTree.isBlack x s) Q := by
  unfold StdTree.isBlack
  rcases h with ⟨rfl, rfl⟩ | ⟨h0, hc, rfl⟩
  · exact .pure q
  · rw [isNull_of h0]
    simp only [Bool.false_eq_true, ite_false]
    step .color hc
    rw [paint_black]
    exact .pure q

theorem T.shade {cs : List Ptr} {V : Ptr → Cell} {up x : Ptr} {ns : List Nat} {k : Nat} {c : Bool} (t : T V up x ns k c)
    (h : ∀ b ∈ ns, start b ∈ cs) : x = .null ∧ c = true ∨ x ≠ .null ∧ x ∈ cs ∧ (V x).dark = c := by
  by_cases hx : x = .null
  · exact .inl ⟨hx, (t.empty hx).2.2⟩
  · exact .inr ⟨hx, (t.within h).resolve_left hx, t.dark hx⟩

/-- Like `T`, but nothing is said about the colour of the root. -/
inductive Loose (V : Ptr → Cell) : Ptr → Ptr → List Nat → Nat → Prop
  | nil {up : Ptr} : Loose V up .null [] 0
  | node {up x : Ptr} {b h k : Nat} {ls rs ns : List Nat} {c1 c2 : Bool} (hx : x = start b) (hu : (V x).up = up)
      (hl : T V x ((V x).kid .left) ls h c1) (hr : T V x ((V x).kid .right) rs h c2) (hn : ns = ls ++ b :: rs)
      (hk : k = h + (V x).dark.toNat) : Loose V up x ns k

section
variable {V W : Ptr → Cell} {up x hdr : Ptr} {ns all : List Nat} {k : Nat} {c : Bool}

theorem T.loose (t : T V up x ns k c) : Loose V up x ns k := by
  cases t with
  | nil => exact .nil
  | node hx hu hc hl hr hb hn hk => exact .node hx hu hl hr hn (by rw [hc]; exact hk)

theorem Loose.of (d : Side) {b h : Nat} {ks os : List Nat} {c1 c2 : Bool} (hx : x = start b) (hu : (V x).up = up)
    (h1 : T V x ((V x).kid d) ks h c1) (h2 : T V x ((V x).kid d.other) os h c2) (hk : k = h + (V x).dark.toNat) :
    Loose V up x (seq d ks b os) k := by
  cases d
  · exact .node hx hu h1 h2 rfl hk
  · exact .node hx hu h2 h1 rfl hk

theorem Loose.root (t : Loose V up x ns k) : x = .null ∨ ∃ b ∈ ns, x = start b := by
  cases t with
  | nil => exact .inl rfl
  | @node _ b _ _ _ _ _ _ _ hx _ _ _ hn => exact .inr ⟨b, by simp [hn], hx⟩

theorem Loose.tight (t : Loose V up x ns k) (h : x = .null ∨ (V x).dark = true) : T V up x ns k true := by
  cases t with
  | nil => exact .nil
  | @node _ b _ _ _ _ _ _ _ hx hu hl hr hn hk =>
    have h := h.resolve_left fun e => start_ne b (hx.symm.trans e)
    exact .node hx hu h hl hr (.inl rfl) hn (by rw [hk, h])

/-- With a red root made black, each path has one black node more. -/
theorem Loose.black (t : Loose V up x ns k) (hd : ns.Nodup) : ∃ j, T (put' V x { V x with dark := true }) up x ns j true ∧
    (x ≠ .null → (V x).dark = false → j = k + 1) := by
  cases t with
  | nil => exact ⟨0, .nil, fun h => absurd rfl h⟩
  | @node _ b h _ ls rs _ c1 c2 hx hu hl hr hn hk =>
    subst hn
    have hp := (List.perm_middle (l₁ := ls) (a := b) (l₂ := rs)).nodup_iff.1 hd
    simp only [List.nodup_cons, List.mem_append, not_or] at hp
    have ne : ∀ a, a ≠ b → start a ≠ x := fun a ha e => ha (start_inj (e.trans hx))
    refine ⟨h + 1, .node (h := h) (c1 := c1) (c2 := c2) hx (by rw [put_self]; exact hu) (by rw [put_self]) ?_ ?_ (.inl rfl) rfl rfl,
      fun _ e => by rw [hk, e]; rfl⟩
    · rw [put_self]
      exact hl.same fun a ha => put_other (ne a fun e => hp.1.1 (e ▸ ha))
    · rw [put_self]
      exact hr.same fun a ha => put_other (ne a fun e => hp.1.2 (e ▸ ha))

/-- What the loop leaves for `x`, its result: once `x` is black, the whole tree is as it should be. -/
structure Almost (V W : Ptr → Cell) (hdr : Ptr) (all : List Nat) (x : Ptr) : Prop where
  tree : ∃ k, T (put' W x { W x with dark := true }) hdr (W hdr).up all k true
  kid : (W hdr).kid = (V hdr).kid
  dark : (W hdr).dark = (V hdr).dark
  root : x = .null ∨ ∃ b ∈ all, x = start b

theorem Almost.of (t : T W hdr (W hdr).up all k true) (h : x = .null ∨ (∃ b ∈ all, x = start b) ∧ (W x).dark = true)
    (h1 : (W hdr).kid = (V hdr).kid) (h2 : (W hdr).dark = (V hdr).dark) : Almost V W hdr all x := by
  refine ⟨⟨k, t.same fun b _ => ?_⟩, h1, h2, h.imp id fun h => h.1⟩
  by_cases e : start b = x
  · have h := (h.resolve_left fun e' => start_ne b (e.trans e')).2
    rw [e, put_self]
    cases hw : W x with
    | mk dark up kid =>
      rw [hw] at h
      obtain rfl : dark = true := h
      rfl
  · exact put_other e

theorem Almost.since {V0 : Ptr → Cell} (a : Almost V W hdr all x) (h1 : (V hdr).kid = (V0 hdr).kid)
    (h2 : (V hdr).dark = (V0 hdr).dark) : Almost V0 W hdr all x := ⟨a.tree, a.kid.trans h1, a.dark.trans h2, a.root⟩

theorem Ctx.up_ne {pre post : List Nat} {h : Nat} {cs : List Ptr} (t : Ctx V hdr up x pre post h c) (E : Env hdr cs all) :
    up ≠ .null := by
  rcases t.up_mem with e | ⟨b, _, e⟩
  · rw [e]
    exact E.real
  · rw [e]
    exact start_ne b
end

/-- The end of the loop: `w`, whose outer child is red, takes the place of `p`. -/
theorem Runs.lifted {hdr : Ptr} {cs : List Ptr} {all pre post ns bs os : List Nat} {V : Ptr → Cell} {g p w x : Ptr}
    {pb wb h : Nat} {c cb pd : Bool} {s : Site} (E : Env hdr cs all) (d : Side) (hp : p = start pb) (hw : w = start wb)
    (pu : (V p).up = g) (pc : (V p).dark = c) (pk : (V p).kid d = x) (pw : (V p).kid d.other = w)
    (low : T V p x ns h true) (near : T V w ((V w).kid d) bs h cb) (far : T V w ((V w).kid d.other) os h false)
    (above : Ctx V hdr g p pre post (h + 1 + c.toNat) pd) (hc : c = true ∨ pd = true)
    (hall : pre ++ seq d ns pb (seq d bs wb os) ++ post = all) :
    Runs cs V (lift d x p w hdr s) fun r W => Almost V W hdr all r := by
  have perm : List.Perm all (pb :: wb :: (ns ++ (bs ++ (os ++ (pre ++ post))))) := by
    rw [← hall]
    exact List.perm_iff_count.2 fun a => by
      cases d <;> simp only [seq, List.count_append, List.count_cons] <;> omega
  have hd := perm.nodup_iff.1 E.once
  have mem : ∀ z ∈ pb :: wb :: (ns ++ (bs ++ (os ++ (pre ++ post)))), z ∈ all := fun z hz => perm.mem_iff.2 hz
  have hd' : (pb :: wb :: (bs ++ (pre ++ post))).Nodup := hd.sublist (.cons_cons _ (.cons_cons _
    (((List.sublist_append_right os _).append_left bs).trans (List.sublist_append_right ns _))))
  obtain ⟨o, ho⟩ : ∃ o, o = (V w).kid d.other := ⟨_, rfl⟩
  rw [← ho] at far
  have o0 : o ≠ .null := fun e => by cases (far.empty e).2.2
  have hpc : p ∈ cs := hp ▸ E.node pb (mem pb (by simp))
  have hwc : w ∈ cs := hw ▸ E.node wb (mem wb (by simp))
  have hoc : o ∈ cs := (far.within fun b hb => E.node b (mem b (by simp [hb]))).resolve_left o0
  simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at hd
  have p0 : p ≠ .null := hp ▸ start_ne pb
  have w0 : w ≠ .null := hw ▸ start_ne wb
  have hpw : p ≠ w := by
    rw [hp, hw]
    exact fun e => hd.1.1 (start_inj e)
  have po : o ≠ p := far.root_off (.at hp (by grind)) p0
  have wo' : o ≠ w := far.root_off (.at hw (by grind)) w0
  have hdp : hdr ≠ p := hp ▸ E.own pb
  have hdw : hdr ≠ w := hw ▸ E.own wb
  have hdo : hdr ≠ o := (far.root_off E.far E.real).symm
  have np := near.root_off (.at hp (by grind)) p0
  have nw := near.root_off (.at hw (by grind)) w0
  have no : (V w).kid d ≠ o := by
    rcases far.root with e | ⟨b, hb, e⟩
    · exact absurd e o0
    · exact near.root_off (.at e (by grind)) o0
  have hdn : hdr ≠ (V w).kid d := (near.root_off E.far E.real).symm
  unfold lift
  step .color hpc
  rw [pc]
  step .setDark hwc
  step .setBlack hpc
  step .child hwc
  rw [put_other hpw.symm, put_self]
  try dsimp only
  rw [← ho, isNull_of o0]
  simp only [Bool.false_eq_true, ite_false]
  refine .bind (.setBlack hoc ?_)
  try dsimp only
  generalize hV2 : put' (put' (put' V w _) p _) o _ = V2
  have v1 : V2 p = { V p with dark := true } := by rw [← hV2, put_other po.symm, put_self, put_other hpw]
  have v2 : V2 w = { V w with dark := c } := by rw [← hV2, put_other wo'.symm, put_other hpw.symm, put_self]
  have v3 : V2 o = { V o with dark := true } := by rw [← hV2, put_self, put_other po, put_other wo']
  have v4 : ∀ z, z ≠ p → z ≠ w → z ≠ o → V2 z = V z := fun z h1 h2 h3 => by
    rw [← hV2, put_other h3, put_other h1, put_other h2]
  clear hV2
  have off : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ pb ∧ z ≠ wb ∧ z ∉ os) → ∀ z ∈ zs, V2 (start z) = V (start z) :=
    fun zs h z hz => v4 _ (Far.at hp (fun z hz => (h z hz).1) z hz) (Far.at hw (fun z hz => (h z hz).2.1) z hz)
      (far.far (fun z hz => (h z hz).2.2) z hz)
  have above2 : Ctx V2 hdr g p pre post (h + 1 + c.toNat) pd := above.same (off _ (by grind)) (by rw [v4 hdr hdp hdw hdo])
  have near2 : T V2 w ((V2 w).kid d) bs h cb := by
    rw [v2]
    exact near.same (off _ (by grind))
  refine .bind (.rotate E above2 hp hw (by rw [v1]; exact pu) (d := d) (by rw [v1]; exact pw) near2 hd'
    (fun z hz => mem z (by simp only [List.mem_cons, List.mem_append] at hz ⊢; grind)) s fun W t tu => ?_)
  have hh := tu.header hdp hdw (by rw [v2]; exact hdn)
  rw [v4 hdr hdp hdw hdo] at hh
  have gf : ∀ zs : List Nat, (∀ z ∈ zs, z ∉ pre ++ post) → Far zs g := fun zs h => above.far E h
  have w1 : W w = ⟨c, g, fun e => if e = d then p else (V w).kid e⟩ := by rw [tu.upper, v2]
  have w2 : W p = ⟨true, w, fun e => if e = d.other then (V w).kid d else (V p).kid e⟩ := by rw [tu.lower, v1, v2]
  have w3 : (V w).kid d ≠ .null → W ((V w).kid d) = { V ((V w).kid d) with up := p } := by
    intro h0
    have := tu.inner (by rw [v2]; exact h0)
    rw [v2] at this
    rw [← v4 _ np nw no]
    exact this
  have wo : ∀ z, z ≠ p → z ≠ w → z ≠ (V w).kid d → z ≠ g → W z = V2 z := fun z h1 h2 h3 h4 =>
    tu.other z h1 h2 (by rw [v2]; exact h3) h4
  clear tu above2 near2 v1 v2
  have off2 : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ pb ∧ z ≠ wb ∧ z ∉ bs ∧ z ∉ pre ++ post) → ∀ z ∈ zs, W (start z) = V2 (start z) :=
    fun zs h z hz => wo _ (Far.at hp (fun z hz => (h z hz).1) z hz) (Far.at hw (fun z hz => (h z hz).2.1) z hz)
      (near.far (fun z hz => (h z hz).2.2.1) z hz) (gf _ (fun z hz => (h z hz).2.2.2) z hz)
  have tl : T W p x ns h true := (low.same (off _ (by grind))).same (off2 _ (by simp only [List.mem_append]; grind))
  have tn : T W p ((V w).kid d) bs h cb := near.under (by grind) (fun z hz hne => by
    rw [wo _ (Far.at hp (zs := bs) (by grind) z hz) (Far.at hw (zs := bs) (by grind) z hz) hne
      (gf bs (by simp only [List.mem_append]; grind) z hz)]
    exact off bs (by grind) z hz) w3
  have oo : ∀ z ∈ os, W (start z) = V2 (start z) := off2 _ (by simp only [List.mem_append]; grind)
  have w4 : W o = { V o with dark := true } := by
    rcases far.root with e | ⟨b, hb, e⟩
    · exact absurd e o0
    · rw [← v3, e]
      exact oo b hb
  have to : T W w o os (h + 1) true := by
    have := far.redo (W := W) (v := w) (c' := true) (by grind) o0 (fun b hb hne => (oo b hb).trans (v4 _
      (Far.at hp (zs := os) (by grind) b hb) (Far.at hw (zs := os) (by grind) b hb) hne))
      (by rw [w4]; exact far.parent o0) (by rw [w4]) (by rw [w4]) (.inl rfl)
    simpa using this
  have tp : T W w p (seq d ns pb bs) (h + 1) true :=
    T.of (V := W) (h := h) (c := true) d hp (by rw [w2]) (by rw [w2]) (by rw [w2]; simpa [ne_other, pk] using tl)
      (by rw [w2]; simpa using tn) (.inl rfl)
  have tw : T W g w (seq d (seq d ns pb bs) wb os) (h + 1 + c.toNat) c :=
    T.of (V := W) (h := h + 1) (c := c) d hw (by rw [w1]) (by rw [w1]) (by rw [w1]; simpa using tp)
      (by rw [w1]; simpa [other_ne, ← ho] using to) (.inr ⟨rfl, rfl⟩)
  obtain ⟨k, whole⟩ := t.plug tw hc
  rw [show pre ++ seq d (seq d ns pb bs) wb os ++ post = all by rw [← hall]; cases d <;> simp [seq]] at whole
  refine .pure (.of whole ?_ hh.1 hh.2)
  by_cases x0 : x = .null
  · exact .inl x0
  · refine .inr ⟨?_, tl.dark x0⟩
    obtain ⟨b, hb, e⟩ := tl.root.resolve_left x0
    exact ⟨b, mem b (by simp [hb]), e⟩

/-- A step of the loop if the sibling `w` is black. `next` is only asked about `p`, with one black node less below it. -/
theorem Runs.refillAt {hdr : Ptr} {cs : List Ptr} {all pre post ns ss : List Nat} {V : Ptr → Cell} {g p w x : Ptr}
    {pb h : Nat} {c pd : Bool} {s : Site} {next : Ptr × Ptr → M Ptr} (E : Env hdr cs all) (d : Side) (hp : p = start pb)
    (pu : (V p).up = g) (pc : (V p).dark = c) (pk : (V p).kid d = x) (pw : (V p).kid d.other = w)
    (low : T V p x ns h true) (sib : T V p w ss (h + 1) true)
    (above : Ctx V hdr g p pre post (h + 1 + c.toNat) pd) (hc : c = true ∨ pd = true)
    (hall : pre ++ seq d ns pb ss ++ post = all)
    (more : ∀ W : Ptr → Cell, W hdr = V hdr → Loose W g p (seq d ns pb ss) (h + c.toNat) →
      Ctx W hdr g p pre post (h + c.toNat + 1) pd → Runs cs W (next (p, g)) fun r W2 => Almost W W2 hdr all r) :
    Runs cs V (refillAt next d x p w hdr s) fun r W => Almost V W hdr all r := by
  have w0 : w ≠ .null := fun e => by have := (sib.empty e).2.1; omega
  obtain ⟨wb, bs, os, h', cb, co, hw, wu, wd, near, far, _, hss, hk⟩ := sib.inv w0 d
  obtain rfl : h' = h := by
    have := hk
    simp only [Bool.toNat_true] at this
    omega
  subst hss
  clear hk
  have perm : List.Perm all (pb :: wb :: (ns ++ (bs ++ (os ++ (pre ++ post))))) := by
    rw [← hall]
    exact List.perm_iff_count.2 fun a => by
      cases d <;> simp only [seq, List.count_append, List.count_cons] <;> omega
  have nd := perm.nodup_iff.1 E.once
  have mem : ∀ z ∈ pb :: wb :: (ns ++ (bs ++ (os ++ (pre ++ post)))), z ∈ all := fun z hz => perm.mem_iff.2 hz
  simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at nd
  have hpc : p ∈ cs := hp ▸ E.node pb (mem pb (by simp))
  have hwc : w ∈ cs := hw ▸ E.node wb (mem wb (by simp))
  have bc : ∀ b ∈ bs, start b ∈ cs := fun b hb => E.node b (mem b (by simp [hb]))
  have oc : ∀ b ∈ os, start b ∈ cs := fun b hb => E.node b (mem b (by simp [hb]))
  have hpw : p ≠ w := by
    rw [hp, hw]
    exact fun e => nd.1.1 (start_inj e)
  have hdp : hdr ≠ p := hp ▸ E.own pb
  have hdw : hdr ≠ w := hw ▸ E.own wb
  have p0 : p ≠ .null := hp ▸ start_ne pb
  unfold CxxMaps.refillAt
  step .child hwc
  refine .bind (.isBlack (near.shade bc) ?_)
  step .child hwc
  refine .bind (.isBlack (far.shade oc) ?_)
  try dsimp only
  cases co with
  | false =>
    simp only [Bool.and_false, Bool.false_eq_true, ite_false]
    exact .lifted E d hp hw pu pc pk pw low near far above hc hall
  | true =>
    cases cb with
    | true =>
      -- Both children of `w` are black: `w` becomes red, and the loop goes on at `p`.
      simp only [Bool.and_true, ite_true]
      step .setRed hwc
      step .parent hpc
      rw [put_other hpw, pu]
      generalize hW : put' V w _ = W
      have w1 : W w = { V w with dark := false } := by rw [← hW, put_self]
      have wo : ∀ z, z ≠ w → W z = V z := fun z h => by rw [← hW, put_other h]
      clear hW
      have off : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ wb) → ∀ z ∈ zs, W (start z) = V (start z) :=
        fun zs h z hz => wo _ (Far.at hw h z hz)
      have w2 := wo p hpw
      have tw : T W p w (seq d bs wb os) h' false := by
        have := T.of (V := W) (h := h') (c := false) (up := p) d hw (by rw [w1]; exact wu) (by rw [w1])
          (by rw [w1]; exact near.same (off _ (by grind))) (by rw [w1]; exact far.same (off _ (by grind))) (.inr ⟨rfl, rfl⟩)
        simpa using this
      have tl : T W p x ns h' true := low.same (off _ (by grind))
      have lo : Loose W g p (seq d ns pb (seq d bs wb os)) (h' + c.toNat) :=
        .of d hp (by rw [w2, pu]) (by rw [w2, pk]; exact tl) (by rw [w2, pw]; exact tw) (by rw [w2, pc])
      have hh : W hdr = V hdr := wo _ hdw
      refine (more W hh lo ?_).mono fun _ _ a => a.since (by rw [hh]) (by rw [hh])
      rw [Nat.add_right_comm]
      exact above.same (off _ (by simp only [List.mem_append]; grind)) (by rw [hh])
    | false =>
      -- Only the inner child `n` of `w` is red: it is rotated between `p` and `w` first.
      simp only [Bool.and_true, Bool.false_eq_true, ite_false, ite_true]
      obtain ⟨n, hn⟩ : ∃ n, n = (V w).kid d := ⟨_, rfl⟩
      rw [← hn] at near
      have n0 : n ≠ .null := fun e => by cases (near.empty e).2.2
      obtain ⟨nb, as, es, h2, c1, c2, hnb, nu, ndk, ta, te, hcol, hbs, hk⟩ := near.inv n0 d
      obtain ⟨rfl, rfl⟩ := hcol.resolve_left (by decide)
      obtain rfl : h' = h2 := hk
      subst hbs
      have perm2 : List.Perm all (pb :: wb :: nb :: (ns ++ (as ++ (es ++ (os ++ (pre ++ post)))))) := by
        rw [← hall]
        exact List.perm_iff_count.2 fun a => by
          cases d <;> simp only [seq, List.count_append, List.count_cons] <;> omega
      have nd := perm2.nodup_iff.1 E.once
      have mem2 : ∀ z ∈ pb :: wb :: nb :: (ns ++ (as ++ (es ++ (os ++ (pre ++ post))))), z ∈ all :=
        fun z hz => perm2.mem_iff.2 hz
      simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at nd
      have hnc : n ∈ cs := hnb ▸ E.node nb (mem2 nb (by simp))
      have w0' := w0
      have hpn : p ≠ n := by
        rw [hp, hnb]
        exact fun e => nd.1.2.1 (start_inj e)
      have hwn : w ≠ n := by
        rw [hw, hnb]
        exact fun e => nd.2.1.1 (start_inj e)
      have hdn : hdr ≠ n := hnb ▸ E.own nb
      obtain ⟨B, hB⟩ : ∃ B, B = (V n).kid d.other := ⟨_, rfl⟩
      rw [← hB] at te
      have Bp := te.root_off (.at hp (by grind)) p0
      have Bw := te.root_off (.at hw (by grind)) w0
      have Bn := te.root_off (.at hnb (by grind)) n0
      have hdB : hdr ≠ B := (te.root_off E.far E.real).symm
      have Bc : B = .null ∨ B ∈ cs := te.within fun b hb => E.node b (mem2 b (by simp [hb]))
      have xp := low.root_off (.at hp (by grind)) p0
      have xw := low.root_off (.at hw (by grind)) w0
      have xc : x = .null ∨ x ∈ cs := low.within fun b hb => E.node b (mem2 b (by simp [hb]))
      step .child hwc
      rw [← hn]
      step .setBlack hnc
      refine .bind (.setRed hwc ?_)
      try dsimp only
      generalize hV2 : put' (put' V n _) w _ = V2
      have v1 : V2 n = { V n with dark := true } := by rw [← hV2, put_other hwn.symm, put_self]
      have v2 : V2 w = { V w with dark := false } := by rw [← hV2, put_self, put_other hwn]
      have v3 : ∀ z, z ≠ n → z ≠ w → V2 z = V z := fun z h1 h2 => by rw [← hV2, put_other h2, put_other h1]
      clear hV2
      have vp := v3 p hpn hpw
      have vh := v3 hdr hdn hdw
      have hroot : (V hdr).up ∈ cs ∧ w ≠ (V hdr).up := by
        rcases above.root with ⟨_, e⟩ | ⟨b, hb, e⟩
        · rw [e]
          exact ⟨hpc, hpw.symm⟩
        · rw [e]
          refine ⟨E.node b (mem2 b (by simp only [List.mem_cons, List.mem_append] at hb ⊢; grind)), ?_⟩
          rw [hw]
          exact fun e' => by
            have := start_inj e'
            simp only [List.mem_append] at hb
            grind
      refine .bind (Runs.turn (x := w) (y := n) (u := p) (d := d.other) (R := fun _ => True) hwc hnc
        (by rw [v1]; show (V n).kid d.other = _ ∨ _; rw [← hB]; exact Bc) hwn
        (by rw [v1]; show w ≠ (V n).kid d.other; rw [← hB]; exact Bw.symm)
        (by rw [v1]; show n ≠ (V n).kid d.other; rw [← hB]; exact Bn.symm) hpw hpn
        (by rw [v1]; show p ≠ (V n).kid d.other; rw [← hB]; exact Bp.symm)
        (by rw [v2]; exact wu) (by rw [v2, other_other]; exact hn.symm)
        (fun V3 h1 h2 => ?_) fun V4 W _ same tu => ?_)
      · have e1 : V3 p = V p := by
          rw [h1 p hpw hpn (by rw [v1]; show p ≠ (V n).kid d.other; rw [← hB]; exact Bp.symm), vp]
        have e2 : V3 hdr = V hdr := by
          rw [h1 hdr hdw hdn (by rw [v1]; show hdr ≠ (V n).kid d.other; rw [← hB]; exact hdB), vh]
        exact (Runs.replace_in (e := d.other) E.header hwc hpc h2 (by rw [e2]; exact hroot.1) (by rw [e2]; exact hroot.2)
          hdp.symm (by rw [e1]; exact pw) (by rw [e1, other_other, pk]; exact xc) (by rw [e1, other_other, pk]; exact xw)
          d.other s).mono fun _ _ sw => ⟨sw, trivial⟩
      try dsimp only
      have np := tu.node hdp.symm
      have w1 : W n = ⟨true, p, fun e => if e = d.other then w else (V n).kid e⟩ := by rw [tu.upper, v1]
      have w2 : W w = ⟨false, n, fun e => if e = d then B else (V w).kid e⟩ := by rw [tu.lower, v1, v2, other_other, hB]
      have w3 : B ≠ .null → W B = { V B with up := w } := by
        intro h0
        have := tu.inner (by rw [v1]; show (V n).kid d.other ≠ _; rw [← hB]; exact h0)
        rw [v1] at this
        dsimp only at this
        rw [← hB, v3 B Bn Bw] at this
        exact this
      have wo : ∀ z, z ≠ w → z ≠ n → z ≠ B → z ≠ p → W z = V z := fun z h1 h2 h3 h4 => by
        rw [tu.other z h1 h2 (by rw [v1]; show z ≠ (V n).kid d.other; rw [← hB]; exact h3) h4, v3 z h2 h1]
      have w5 : (W p).up = g := by rw [np.1, vp, pu]
      have w6 : (W p).dark = c := by rw [tu.dark, vp, pc]
      have w7 : (W p).kid d.other = n := by rw [np.2, vp, pw]; simp
      have w8 : (W p).kid d = x := by rw [np.2, vp, pk]; simp [xw]
      clear tu same np v1 v2 v3
      have off : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ pb ∧ z ≠ wb ∧ z ≠ nb ∧ z ∉ es) → ∀ z ∈ zs, W (start z) = V (start z) :=
        fun zs h z hz => wo _ (Far.at hw (fun z hz => (h z hz).2.1) z hz) (Far.at hnb (fun z hz => (h z hz).2.2.1) z hz)
          (te.far (fun z hz => (h z hz).2.2.2) z hz) (Far.at hp (fun z hz => (h z hz).1) z hz)
      have t1 : T W n ((V n).kid d) as h' true := ta.same (off _ (by grind))
      have t2 : T W w B es h' true := te.under (by grind) (fun z hz hne => wo _ (Far.at hw (zs := es) (by grind) z hz)
        (Far.at hnb (zs := es) (by grind) z hz) hne (Far.at hp (zs := es) (by grind) z hz)) w3
      have t3 : T W w ((V w).kid d.other) os h' true := far.same (off _ (by grind))
      have t4 : T W n w (seq d es wb os) h' false := by
        have := T.of (V := W) (h := h') (c := false) (up := n) d hw (by rw [w2]) (by rw [w2]) (by rw [w2]; simpa using t2)
          (by rw [w2]; simpa [other_ne] using t3) (.inr ⟨rfl, rfl⟩)
        simpa using this
      have hh : W hdr = V hdr := wo _ hdw hdn hdB hdp
      step .child hpc
      rw [w7]
      refine (Runs.lifted (V := W) (w := n) (wb := nb) (bs := as) (os := seq d es wb os) E d hp hnb w5 w6 w8 w7
        (low.same (off _ (by grind))) (by rw [w1]; simpa [ne_other] using t1) (by rw [w1]; simpa using t4)
        (above.same (off _ (by simp only [List.mem_append]; grind)) (by rw [hh])) hc ?_).mono fun _ _ a =>
          a.since (by rw [hh]) (by rw [hh])
      rw [← hall]
      cases d <;> simp [seq]

/-- What the loop does from its place on, for each tree with a shorter way to the root. -/
def Goes (hdr : Ptr) (cs : List Ptr) (all : List Nat) (n : Nat) (next : Ptr × Ptr → M Ptr) : Prop :=
  ∀ (V : Ptr → Cell) (p x : Ptr) (h : Nat) (pre post ns : List Nat) (pd : Bool), (pre ++ post).length + 2 ≤ n →
    Loose V p x ns h → Ctx V hdr p x pre post (h + 1) pd → pre ++ ns ++ post = all →
    Runs cs V (next (x, p)) fun r W => Almost V W hdr all r

/-- A step of the loop at a black `x` that is not the root. A red sibling is rotated away first. -/
theorem Runs.refillBelow {hdr : Ptr} {cs : List Ptr} {all pre post ns ss : List Nat} {V : Ptr → Cell} {g p x : Ptr}
    {pb h n : Nat} {c sc pd : Bool} {s : Site} {next : Ptr × Ptr → M Ptr} (E : Env hdr cs all) (d : Side) (hp : p = start pb)
    (pu : (V p).up = g) (pc : (V p).dark = c) (pk : (V p).kid d = x)
    (low : T V p x ns h true) (sib : T V p ((V p).kid d.other) ss (h + 1) sc)
    (above : Ctx V hdr g p pre post (h + 1 + c.toNat) pd) (hc : c = true ∨ sc = true ∧ pd = true)
    (hall : pre ++ seq d ns pb ss ++ post = all) (hn : (pre ++ post).length + ss.length + 2 ≤ n)
    (more : Goes hdr cs all n next) : Runs cs V (refillBelow next d x p hdr s) fun r W => Almost V W hdr all r := by
  obtain ⟨w, hw'⟩ : ∃ w, w = (V p).kid d.other := ⟨_, rfl⟩
  rw [← hw'] at sib
  have w0 : w ≠ .null := fun e => by have := (sib.empty e).2.1; omega
  have mem0 : ∀ z, z = pb ∨ z ∈ ss → z ∈ all := fun z hz => by
    rw [← hall]
    cases d <;> simp only [seq, List.mem_append, List.mem_cons] <;> grind
  have hpc : p ∈ cs := hp ▸ E.node pb (mem0 pb (.inl rfl))
  have hwc : w ∈ cs := (sib.within fun b hb => E.node b (mem0 b (.inr hb))).resolve_left w0
  unfold CxxMaps.refillBelow
  step .child hpc
  rw [← hw']
  step .color hwc
  rw [sib.dark w0, paint_eq]
  cases sc with
  | true =>
    simp only [Bool.not_true, Bool.false_eq_true, ite_false]
    refine .refillAt E d hp pu pc pk hw'.symm low sib above (hc.imp id fun h => h.2) hall fun W hh lo ctx => ?_
    exact more W g p _ _ _ _ _ (by omega) lo ctx hall
  | false =>
    simp only [Bool.not_false, ite_true]
    obtain rfl : c = true := hc.resolve_right fun h => by cases h.1
    obtain ⟨wb, bs, os, h', cb, co, hw, wu, wd, near, far, hcol, hss, hk⟩ := sib.inv w0 d
    obtain ⟨rfl, rfl⟩ := hcol.resolve_left (by decide)
    obtain rfl : h + 1 = h' := hk
    subst hss
    have perm : List.Perm all (pb :: wb :: (ns ++ (bs ++ (os ++ (pre ++ post))))) := by
      rw [← hall]
      exact List.perm_iff_count.2 fun a => by
        cases d <;> simp only [seq, List.count_append, List.count_cons] <;> omega
    have nd := perm.nodup_iff.1 E.once
    have mem : ∀ z ∈ pb :: wb :: (ns ++ (bs ++ (os ++ (pre ++ post)))), z ∈ all := fun z hz => perm.mem_iff.2 hz
    have nd' : (pb :: wb :: (bs ++ (pre ++ post))).Nodup := nd.sublist (.cons_cons _ (.cons_cons _
      (((List.sublist_append_right os _).append_left bs).trans (List.sublist_append_right ns _))))
    simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at nd
    have hpw : p ≠ w := by
      rw [hp, hw]
      exact fun e => nd.1.1 (start_inj e)
    have hdp : hdr ≠ p := hp ▸ E.own pb
    have hdw : hdr ≠ w := hw ▸ E.own wb
    have p0 : p ≠ .null := hp ▸ start_ne pb
    have hdn : hdr ≠ (V w).kid d := (near.root_off E.far E.real).symm
    have np := near.root_off (.at hp (by grind)) p0
    have nw := near.root_off (.at hw (by grind)) w0
    have xw := low.root_off (.at hw (by grind)) w0
    step .setBlack hwc
    refine .bind (.setRed hpc ?_)
    try dsimp only
    generalize hV2 : put' (put' V w _) p _ = V2
    have v1 : V2 p = { V p with dark := false } := by rw [← hV2, put_self, put_other hpw]
    have v2 : V2 w = { V w with dark := true } := by rw [← hV2, put_other hpw.symm, put_self]
    have v3 : ∀ z, z ≠ p → z ≠ w → V2 z = V z := fun z h1 h2 => by rw [← hV2, put_other h1, put_other h2]
    clear hV2
    have off : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ pb ∧ z ≠ wb) → ∀ z ∈ zs, V2 (start z) = V (start z) :=
      fun zs h z hz => v3 _ (Far.at hp (fun z hz => (h z hz).1) z hz) (Far.at hw (fun z hz => (h z hz).2) z hz)
    have above2 := above.same (off _ (by simp only [List.mem_append]; grind)) (by rw [v3 hdr hdp hdw])
    have near2 : T V2 w ((V2 w).kid d) bs (h + 1) true := by
      rw [v2]
      exact near.same (off _ (by grind))
    refine .bind (.rotate E above2 hp hw (by rw [v1]; exact pu) (d := d) (by rw [v1]; exact hw'.symm) near2 nd'
      (fun z hz => mem z (by simp only [List.mem_cons, List.mem_append] at hz ⊢; grind)) s fun W t tu => ?_)
    have hh := tu.header hdp hdw (by rw [v2]; exact hdn)
    rw [v3 hdr hdp hdw] at hh
    have w1 : W w = ⟨true, g, fun e => if e = d then p else (V w).kid e⟩ := by rw [tu.upper, v2]
    have w2 : W p = ⟨false, w, fun e => if e = d.other then (V w).kid d else (V p).kid e⟩ := by rw [tu.lower, v1, v2]
    have w3 : (V w).kid d ≠ .null → W ((V w).kid d) = { V ((V w).kid d) with up := p } := by
      intro h0
      have := tu.inner (by rw [v2]; exact h0)
      rw [v2] at this
      rw [← v3 _ np nw]
      exact this
    have wo : ∀ z, z ≠ p → z ≠ w → z ≠ (V w).kid d → z ≠ g → W z = V z := fun z h1 h2 h3 h4 => by
      rw [tu.other z h1 h2 (by rw [v2]; exact h3) h4, v3 z h1 h2]
    clear tu above2 near2 v1 v2 v3 off
    have off : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ pb ∧ z ≠ wb ∧ z ∉ bs ∧ z ∉ pre ++ post) → ∀ z ∈ zs, W (start z) = V (start z) :=
      fun zs h z hz => wo _ (Far.at hp (fun z hz => (h z hz).1) z hz) (Far.at hw (fun z hz => (h z hz).2.1) z hz)
        (near.far (fun z hz => (h z hz).2.2.1) z hz) (above.far E (fun z hz => (h z hz).2.2.2) z hz)
    have tl : T W p x ns h true := low.same (off _ (by simp only [List.mem_append]; grind))
    have tn : T W p ((V w).kid d) bs (h + 1) true := near.under (by grind) (fun z hz hne => wo _
      (Far.at hp (zs := bs) (by grind) z hz) (Far.at hw (zs := bs) (by grind) z hz) hne
      (above.far E (zs := bs) (by simp only [List.mem_append]; grind) z hz)) w3
    have tf : T W w ((V w).kid d.other) os (h + 1) true := far.same (off _ (by simp only [List.mem_append]; grind))
    have ctx : Ctx W hdr w p (before d pre os wb) (behind d wb os post) (h + 1) true :=
      .down d hw (by rw [w1]) (by rw [w1]) (by rw [w1]; simp) (by rw [w1]; simpa [other_ne] using tf) (.inl rfl) rfl t rfl rfl
    step .child hpc
    have w4 : (W p).kid d.other = (V w).kid d := by rw [w2]; simp
    rw [w4]
    refine (Runs.refillAt (V := W) (c := false) (ss := bs) E d hp (by rw [w2]) (by rw [w2]) (by rw [w2]; simp [ne_other, pk]) w4 tl tn
      ctx (.inr rfl) ?_ fun W2 hh2 lo ctx2 => ?_).mono fun _ _ a => a.since hh.1 hh.2
    · rw [order, ← hall]
      cases d <;> simp [seq]
    · refine more W2 w p _ _ _ _ _ ?_ lo ctx2 ?_
      · cases d <;> simp only [before, behind, seq, List.length_append, List.length_cons, List.length_nil] at hn ⊢ <;> omega
      · rw [order, ← hall]
        cases d <;> simp [seq]

/-- The loop, for a tree at `x` whose paths have one black node less than the others. -/
theorem Runs.refilled {hdr : Ptr} {cs : List Ptr} {all : List Nat} {s : Site} (E : Env hdr cs all) :
    ∀ n : Nat, Goes hdr cs all n (M.loop (refillStep hdr s) n) := by
  intro n
  induction n with
  | zero =>
    intro V p x h pre post ns pd hn
    omega
  | succ n ih =>
    intro V p x h pre' post' ns c hn tree ctx hall
    show Runs cs V (refillStep hdr s (M.loop (refillStep hdr s) n) (x, p)) _
    have perm : List.Perm all (ns ++ (pre' ++ post')) := by
      rw [← hall]
      exact List.perm_iff_count.2 fun a => by simp only [List.count_append]; omega
    have hd := List.nodup_append.1 (perm.nodup_iff.1 E.once)
    have mem : ∀ z, z ∈ ns ∨ z ∈ pre' ++ post' → z ∈ all := fun z hz => perm.mem_iff.2 (List.mem_append.2 hz)
    have xc : x = .null ∨ x ∈ cs := tree.root.imp id fun ⟨b, hb, e⟩ => e ▸ E.node b (mem b (.inl hb))
    have xr : x = .null ∨ ∃ b ∈ all, x = start b := tree.root.imp id fun ⟨b, hb, e⟩ => ⟨b, mem b (.inl hb), e⟩
    have xfar : Far (pre' ++ post') x := fun z hz e => by
      rcases tree.root with h | ⟨b, hb, h⟩
      · exact start_ne z (e.trans h)
      · exact hd.2.2 b hb z hz (start_inj (h.symm.trans e.symm))
    have xh : hdr ≠ x := fun e => by
      rcases tree.root with h | ⟨b, hb, h⟩
      · exact E.real (e.trans h)
      · exact E.own b (e.trans h)
    unfold refillStep
    step .parent E.header
    rcases ctx.inv with ⟨rfl, hr, rfl, rfl, rfl⟩ |
      ⟨g, pb, k, d, pre, post, ss, sc, pd, hu, hg, hc, hk, hs, hb, hh, above, h1, h2⟩
    · rw [hr]
      step .eq xc xc
      simp only [decide_true, ite_true]
      obtain ⟨j, t, _⟩ := tree.black hd.1
      refine .pure ⟨⟨j, ?_⟩, rfl, rfl, xr⟩
      rw [hr, ← hall]
      simpa using t
    have hrt : ∃ b ∈ pre' ++ post', (V hdr).up = start b :=
      ctx.root.resolve_left fun e' => E.own pb (e'.1.symm.trans hu)
    obtain ⟨r, hrm, hre⟩ := hrt
    have hne : x ≠ (V hdr).up := by
      rw [hre]
      exact (xfar r hrm).symm
    step .eq xc (.inr (hre ▸ E.node r (mem r (.inr hrm))))
    simp only [decide_eq_false hne, Bool.false_eq_true, ite_false]
    by_cases dark : x = .null ∨ (V x).dark = true
    · refine .bind (.isBlack (c := true) ?_ ?_)
      · by_cases x0 : x = .null
        · exact .inl ⟨x0, rfl⟩
        · exact .inr ⟨x0, xc.resolve_left x0, dark.resolve_left x0⟩
      simp only [ite_true]
      have hpc : p ∈ cs := ctx.up_in E fun b hb => mem b (.inr hb)
      subst h1 h2
      have sfar : ∀ z ∈ ss, z ∈ all := fun z hz => mem z (.inr (hole_mem (.inr (.inl hz))))
      have s0 : (V p).kid d.other ≠ .null := fun e => by have := (hs.empty e).2.1; omega
      have sx : x ≠ (V p).kid d.other := by
        rcases hs.root with e | ⟨b, hb, e⟩
        · exact absurd e s0
        · rw [e]
          exact (xfar b (hole_mem (.inr (.inl hb)))).symm
      step .child hpc
      have kl : (V p).kid .left = .null ∨ (V p).kid .left ∈ cs := by
        rcases side_or d .left with e | e
        · rw [e, hk]
          exact xc
        · rw [e]
          exact hs.within fun b hb => E.node b (sfar b hb)
      step .eq xc kl
      have side : (if decide (x = (V p).kid .left) = true then Side.left else Side.right) = d := by
        cases d
        · simp [hk]
        · have : x ≠ (V p).kid .left := sx
          simp [this]
      rw [side]
      refine .refillBelow E d hu hg hc hk (tree.tight dark) hs (hh ▸ above) hb ?_ ?_ ih
      · rw [← hall, order]
      · cases d <;> simp only [before, behind, List.length_append, List.length_cons, List.length_nil] at hn ⊢ <;> omega
    · obtain ⟨x0, red⟩ := not_or.1 dark
      have red : (V x).dark = false := by simpa using red
      refine .bind (.isBlack (c := false) (.inr ⟨x0, xc.resolve_left x0, red⟩) ?_)
      simp only [Bool.false_eq_true, ite_false]
      obtain ⟨j, t, hj⟩ := tree.black hd.1
      obtain rfl := hj x0 red
      have ctx2 : Ctx (put' V x { V x with dark := true }) hdr p x pre' post' (h + 1) c :=
        ctx.same (fun z hz => put_other (xfar z hz)) (by rw [put_other xh])
      obtain ⟨k', whole⟩ := ctx2.plug t (.inl rfl)
      refine .pure ⟨⟨k', ?_⟩, rfl, rfl, xr⟩
      rw [put_other xh, hall] at whole
      exact whole

/-- `refill` on a tree at `x` whose paths have one black node less. `z` is the node that was taken out. -/
theorem Runs.refill {hdr : Ptr} {cs : List Ptr} {all pre post ns : List Nat} {V : Ptr → Cell} {p x : Ptr} {z h : Nat} {pd : Bool}
    {s : Site} (E : Env hdr cs all) (once : (z :: all).Nodup) (hz : start z ∈ cs) (tree : Loose V p x ns h)
    (ctx : Ctx V hdr p x pre post (h + 1) pd) (hall : pre ++ ns ++ post = all) :
    Runs cs V (StdTree.refill x p hdr s) fun _ W => Fixed V W hdr all := by
  rw [refill_eq]
  refine .bind (.nodes once (fun b hb => (List.mem_cons.1 hb).elim (fun e => e ▸ hz) (E.node b)) fun n hn => ?_)
  have hl : (pre ++ post).length ≤ all.length := by
    rw [← hall]
    simp only [List.length_append]
    omega
  refine .bind ((Runs.refilled E n V p x h pre post ns pd (by simp only [List.length_cons] at hn; omega) tree ctx hall).mono
    fun r W a => ?_)
  obtain ⟨⟨k, t⟩, a1, a2, ar⟩ := a
  try dsimp only
  rcases ar with rfl | ⟨b, hb, e⟩
  · refine .pure ⟨⟨k, t.same fun b _ => (put_other (start_ne b)).symm⟩, a1, a2⟩
  · have hr : hdr ≠ r := e ▸ E.own b
    rw [isNull_of (e ▸ start_ne b : r ≠ .null)]
    simp only [Bool.false_eq_true, ite_false]
    refine .setBlack (e ▸ E.node b hb) ⟨⟨k, ?_⟩, ?_, ?_⟩
    · rw [put_other hr]
      exact t
    · rw [put_other hr]
      exact a1
    · rw [put_other hr]
      exact a2

end CxxMaps
