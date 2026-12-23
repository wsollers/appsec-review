import AppsecReviewProof.Maps.Cells
/-! Red-black trees over the members of cells, as a tree and as a tree with a hole. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)

@[scoped simp] theorem other_other (d : Side) : d.other.other = d := by cases d <;> rfl
@[scoped simp] theorem other_ne (d : Side) : d.other ≠ d := by cases d <;> decide
theorem ne_other (d : Side) : d ≠ d.other := by cases d <;> decide
theorem side_or (d e : Side) : e = d ∨ e = d.other := by cases d <;> cases e <;> simp [Side.other]

/-- `b` between its subtrees, where `ks` is the one on side `d`. -/
def seq (d : Side) (ks : List Nat) (b : Nat) (os : List Nat) : List Nat :=
  match d with
  | .left => ks ++ b :: os
  | .right => os ++ b :: ks

theorem seq_other (d : Side) (ks : List Nat) (b : Nat) (os : List Nat) : seq d.other ks b os = seq d os b ks := by
  cases d <;> rfl

theorem seq_perm (d : Side) (ks : List Nat) (b : Nat) (os : List Nat) : List.Perm (seq d ks b os) (b :: (ks ++ os)) :=
  List.perm_iff_count.2 fun a => by cases d <;> simp only [seq, List.count_append, List.count_cons] <;> omega

/-- `T V up x ns k c`: the tree at `x` below `up` has the nodes `ns` in order, `k` black nodes on each path
and the colour `c`, which is true for black. -/
inductive T (V : Ptr → Cell) : Ptr → Ptr → List Nat → Nat → Bool → Prop
  | nil {up : Ptr} : T V up .null [] 0 true
  | node {up x : Ptr} {b h k : Nat} {ls rs ns : List Nat} {c c1 c2 : Bool} (hx : x = start b) (hu : (V x).up = up)
      (hc : (V x).dark = c) (hl : T V x ((V x).kid .left) ls h c1) (hr : T V x ((V x).kid .right) rs h c2)
      (hb : c = true ∨ c1 = true ∧ c2 = true) (hn : ns = ls ++ b :: rs) (hk : k = h + c.toNat) : T V up x ns k c

theorem start_ne (b : Nat) : start b ≠ .null := by simp [start]

section
variable {V W : Ptr → Cell} {up x hdr : Ptr} {ns : List Nat} {k : Nat} {c : Bool}

theorem T.of (d : Side) {b h : Nat} {ks os : List Nat} {c1 c2 : Bool} (hx : x = start b) (hu : (V x).up = up)
    (hc : (V x).dark = c) (h1 : T V x ((V x).kid d) ks h c1) (h2 : T V x ((V x).kid d.other) os h c2)
    (hb : c = true ∨ c1 = true ∧ c2 = true) : T V up x (seq d ks b os) (h + c.toNat) c := by
  cases d
  · exact .node hx hu hc h1 h2 hb rfl rfl
  · exact .node hx hu hc h2 h1 (hb.imp id fun h => ⟨h.2, h.1⟩) rfl rfl

theorem T.inv (t : T V up x ns k c) (hx : x ≠ .null) (d : Side) : ∃ b ks os h c1 c2, x = start b ∧ (V x).up = up ∧
    (V x).dark = c ∧ T V x ((V x).kid d) ks h c1 ∧ T V x ((V x).kid d.other) os h c2 ∧
    (c = true ∨ c1 = true ∧ c2 = true) ∧ ns = seq d ks b os ∧ k = h + c.toNat := by
  cases t with
  | nil => exact absurd rfl hx
  | @node _ _ b h _ ls rs _ _ c1 c2 hx hu hc hl hr hb hn hk =>
    cases d
    · exact ⟨b, ls, rs, h, c1, c2, hx, hu, hc, hl, hr, hb, hn, hk⟩
    · exact ⟨b, rs, ls, h, c2, c1, hx, hu, hc, hr, hl, hb.imp id fun h => ⟨h.2, h.1⟩, hn, hk⟩

theorem T.empty (t : T V up x ns k c) (hx : x = .null) : ns = [] ∧ k = 0 ∧ c = true := by
  cases t with
  | nil => exact ⟨rfl, rfl, rfl⟩
  | @node _ _ b _ _ _ _ _ _ _ _ hx' => exact absurd (hx'.symm.trans hx) (start_ne b)

theorem T.root (t : T V up x ns k c) : x = .null ∨ ∃ b ∈ ns, x = start b := by
  cases t with
  | nil => exact .inl rfl
  | @node _ _ b _ _ _ _ _ _ _ _ hx _ _ _ _ _ hn => exact .inr ⟨b, by simp [hn], hx⟩

theorem T.root_ne (t : T V up x ns k c) {a : Nat} (ha : a ∉ ns) : start a ≠ x := by
  rcases t.root with h | ⟨b, hb, h⟩
  · rw [h]
    exact start_ne a
  · rw [h]
    exact fun e => ha (start_inj e ▸ hb)

theorem T.same (t : T V up x ns k c) (h : ∀ b ∈ ns, W (start b) = V (start b)) : T W up x ns k c := by
  induction t with
  | nil => exact .nil
  | node hx hu hc _ _ hb hn hk il ir =>
    subst hn
    have e := h _ (List.mem_append_right _ (List.mem_cons_self ..))
    rw [← hx] at e
    refine .node hx (by rw [e]; exact hu) (by rw [e]; exact hc) (by rw [e]; exact il fun b hb => h b (List.mem_append_left _ hb))
      (by rw [e]; exact ir fun b hb => h b (List.mem_append_right _ (List.mem_cons_of_mem _ hb))) hb rfl hk

/-- Another parent for the root, and possibly black instead of red. -/
theorem T.redo (t : T V up x ns k c) {v : Ptr} {c' : Bool} (hd : ns.Nodup) (hx : x ≠ .null)
    (hs : ∀ b ∈ ns, start b ≠ x → W (start b) = V (start b)) (hu : (W x).up = v) (hc : (W x).dark = c')
    (hk : (W x).kid = (V x).kid) (hb : c' = true ∨ c' = c) : T W v x ns (k - c.toNat + c'.toNat) c' := by
  obtain ⟨b, ks, os, h, c1, c2, rfl, hu', hc', t1, t2, hb', rfl, rfl⟩ := t.inv hx .left
  have hp := ((seq_perm .left ks b os).nodup_iff.1 hd)
  simp only [List.nodup_cons, List.mem_append, not_or] at hp
  have mem : ∀ a, a ∈ ks ∨ a ∈ os → a ∈ seq .left ks b os := fun a ha => by
    rw [(seq_perm .left ks b os).mem_iff]
    simp [ha]
  have k1 : T W (start b) ((W (start b)).kid .left) ks h c1 := by
    rw [hk]
    exact t1.same fun a ha => hs a (mem a (.inl ha)) fun e => hp.1.1 (start_inj e ▸ ha)
  have k2 : T W (start b) ((W (start b)).kid Side.left.other) os h c2 := by
    rw [hk]
    exact t2.same fun a ha => hs a (mem a (.inr ha)) fun e => hp.1.2 (start_inj e ▸ ha)
  have hn := T.of .left rfl hu hc k1 k2 (by
    rcases hb with e | e
    · exact .inl e
    · rw [e]
      exact hb')
  rwa [show h + c'.toNat = h + c.toNat - c.toNat + c'.toNat by omega] at hn

theorem T.under (t : T V up x ns k c) {v : Ptr} (hd : ns.Nodup)
    (hs : ∀ b ∈ ns, start b ≠ x → W (start b) = V (start b)) (hx : x ≠ .null → W x = { V x with up := v }) :
    T W v x ns k c := by
  by_cases h0 : x = .null
  · obtain ⟨rfl, rfl, rfl⟩ := t.empty h0
    subst h0
    exact .nil
  · obtain ⟨_, _, _, _, _, _, _, _, hc, _, _, _, _, hk⟩ := t.inv h0 .left
    have := t.redo (c' := c) (v := v) hd h0 hs (by rw [hx h0]) (by rw [hx h0]; exact hc) (by rw [hx h0]) (.inr rfl)
    rwa [show k - c.toNat + c.toNat = k by omega] at this
end

/-! ### A tree with a hole -/

/-- What comes before the subtree on side `d` of `b`, whose other subtree is `ss`. -/
def before (d : Side) (pre ss : List Nat) (b : Nat) : List Nat :=
  match d with
  | .left => pre
  | .right => pre ++ (ss ++ [b])

def behind (d : Side) (b : Nat) (ss post : List Nat) : List Nat :=
  match d with
  | .left => b :: ss ++ post
  | .right => post

theorem order (d : Side) (pre ns ss : List Nat) (b : Nat) (post : List Nat) :
    before d pre ss b ++ ns ++ behind d b ss post = pre ++ seq d ns b ss ++ post := by
  cases d <;> simp [before, behind, seq]

theorem hole_perm (d : Side) (pre ss : List Nat) (b : Nat) (post : List Nat) :
    List.Perm (before d pre ss b ++ behind d b ss post) (b :: (ss ++ (pre ++ post))) :=
  List.perm_iff_count.2 fun a => by
    cases d <;> simp only [before, behind, List.count_append, List.count_cons, List.count_nil] <;> omega

/-- `Ctx V hdr u x pre post h pd`: the whole tree below the header `hdr` without the subtree at `x`, whose parent is
`u`. The nodes `pre` come before it and `post` behind it. A subtree with `h` black nodes on each path fits, and it may
be red if `pd`. -/
inductive Ctx (V : Ptr → Cell) (hdr : Ptr) : Ptr → Ptr → List Nat → List Nat → Nat → Bool → Prop
  | top {u x : Ptr} {h : Nat} {pre post : List Nat} {pd : Bool} (hu : u = hdr) (hr : (V hdr).up = x) (h1 : pre = [])
      (h2 : post = []) (h3 : pd = false) : Ctx V hdr u x pre post h pd
  | down {u x g : Ptr} {b h k : Nat} (d : Side) {pre post pre' post' ss : List Nat} {c sc pd : Bool} (hu : u = start b)
      (hg : (V u).up = g) (hc : (V u).dark = c) (hx : (V u).kid d = x) (hs : T V u ((V u).kid d.other) ss h sc)
      (hb : c = true ∨ sc = true ∧ pd = true) (hk : k = h + c.toNat) (above : Ctx V hdr g u pre post k pd)
      (h1 : pre' = before d pre ss b) (h2 : post' = behind d b ss post) : Ctx V hdr u x pre' post' h c

section
variable {V W : Ptr → Cell} {u x hdr : Ptr} {pre post : List Nat} {h : Nat} {pd : Bool}

theorem hole_mem {d : Side} {ss : List Nat} {a b : Nat} (ha : a = b ∨ a ∈ ss ∨ a ∈ pre ++ post) :
    a ∈ before d pre ss b ++ behind d b ss post := by
  rw [(hole_perm d pre ss b post).mem_iff]
  rcases ha with e | e | e
  · simp [e]
  · simp [e]
  · exact List.mem_cons_of_mem _ (List.mem_append_right _ e)

theorem Ctx.same (t : Ctx V hdr u x pre post h pd) (hw : ∀ b ∈ pre ++ post, W (start b) = V (start b))
    (hr : (W hdr).up = (V hdr).up) : Ctx W hdr u x pre post h pd := by
  induction t with
  | top hu hx h1 h2 h3 => exact .top hu (hr.trans hx) h1 h2 h3
  | @down u x g b h k d pre post pre' post' ss c sc pd hu hg hc hx hs hb hk above h1 h2 ih =>
    subst h1 h2
    have e : W u = V u := by
      rw [hu]
      exact hw b (hole_mem (.inl rfl))
    refine .down d hu (by rw [e]; exact hg) (by rw [e]; exact hc) (by rw [e]; exact hx) (by
      rw [e]
      exact hs.same fun a ha => hw a (hole_mem (.inr (.inl ha)))) hb hk
      (ih fun a ha => hw a (hole_mem (.inr (.inr ha)))) rfl rfl

/-- The root is in the hole, or it is one of the nodes around. -/
theorem Ctx.root (t : Ctx V hdr u x pre post h pd) :
    u = hdr ∧ (V hdr).up = x ∨ ∃ b ∈ pre ++ post, (V hdr).up = start b := by
  induction t with
  | top hu hx => exact .inl ⟨hu, hx⟩
  | @down u x g b h k d pre post pre' post' ss c sc pd hu hg hc hx hs hb hk above h1 h2 ih =>
    subst h1 h2
    rcases ih with ⟨_, e⟩ | ⟨a, ha, e⟩
    · exact .inr ⟨b, hole_mem (.inl rfl), e.trans hu⟩
    · exact .inr ⟨a, hole_mem (.inr (.inr ha)), e⟩

theorem Ctx.up_mem (t : Ctx V hdr u x pre post h pd) : u = hdr ∨ ∃ b ∈ pre ++ post, u = start b := by
  cases t with
  | top hu => exact .inl hu
  | @down _ _ g b _ k d pre post _ _ ss _ sc pd hu hg hc hx hs hb hk above h1 h2 =>
    subst h1 h2
    exact .inr ⟨b, hole_mem (.inl rfl), hu⟩

/-- Fill the hole. -/
theorem Ctx.plug (t : Ctx V hdr u x pre post h pd) :
    ∀ {ns : List Nat} {c : Bool}, T V u x ns h c → c = true ∨ pd = true →
      ∃ k, T V hdr (V hdr).up (pre ++ ns ++ post) k true := by
  induction t with
  | @top _ _ h _ _ _ hu hx h1 h2 h3 =>
    intro ns c t hc
    subst hu hx h1 h2 h3
    simp only [Bool.false_eq_true, or_false] at hc
    subst hc
    exact ⟨h, by simpa using t⟩
  | @down u x g b h k d pre post pre' post' ss c sc pd hu hg hc hx hs hb hk above h1 h2 ih =>
    intro ns c' t hc'
    subst h1 h2 hk hx
    have := ih (T.of d hu hg hc t hs (by
      rcases hb with e | e
      · exact .inl e
      · rcases hc' with e' | e'
        · exact .inr ⟨e', e.1⟩
        · exact .inl e')) (hb.imp id fun e => e.2)
    rwa [order]

/-- A tree can be opened at each of its nodes. -/
theorem locate {up : Ptr} {ns : List Nat} {c : Bool} {a : Nat} (t : T V up x ns h c) (ha : a ∈ ns) :
    ∀ {pre post : List Nat} {pd : Bool}, Ctx V hdr up x pre post h pd → c = true ∨ pd = true →
      ∃ v ns' pre' post' h' c' pd', T V v (start a) ns' h' c' ∧ Ctx V hdr v (start a) pre' post' h' pd' ∧
        (c' = true ∨ pd' = true) ∧ pre' ++ ns' ++ post' = pre ++ ns ++ post := by
  induction t with
  | nil => cases ha
  | @node up x b h k ls rs ns c c1 c2 hx hu hc hl hr hb hn hk il ir =>
    intro pre post pd ctx hp
    subst hn
    have ho := order .left pre ls rs b post
    have ho' := order .right pre rs ls b post
    by_cases e : a = b
    · subst e
      exact ⟨up, _, pre, post, k, c, pd, hx ▸ T.node hx hu hc hl hr hb rfl hk, hx ▸ ctx, hp, rfl⟩
    · simp only [List.mem_append, List.mem_cons, e, false_or] at ha
      rcases ha with ha | ha
      · obtain ⟨v, ns', pre', post', h', c', pd', t', ctx', hp', o⟩ := il ha
          (.down .left hx hu hc rfl hr (by
            rcases hb with e | e
            · exact .inl e
            · exact hp.imp id fun e' => ⟨e.2, e'⟩) hk ctx rfl rfl) (by
            rcases hb with e | e
            · exact .inr e
            · exact .inl e.1)
        exact ⟨v, ns', pre', post', h', c', pd', t', ctx', hp', o.trans ho⟩
      · obtain ⟨v, ns', pre', post', h', c', pd', t', ctx', hp', o⟩ := ir ha
          (.down .right hx hu hc rfl hl (by
            rcases hb with e | e
            · exact .inl e
            · exact hp.imp id fun e' => ⟨e.1, e'⟩) hk ctx rfl rfl) (by
            rcases hb with e | e
            · exact .inr e
            · exact .inl e.2)
        exact ⟨v, ns', pre', post', h', c', pd', t', ctx', hp', o.trans ho'⟩
end

/-- The cells of a tree: the header and the nodes `all`. -/
structure Env (hdr : Ptr) (cs : List Ptr) (all : List Nat) : Prop where
  once : all.Nodup
  real : hdr ≠ .null
  own : ∀ b, hdr ≠ start b
  header : hdr ∈ cs
  node : ∀ b ∈ all, start b ∈ cs

end CxxMaps
