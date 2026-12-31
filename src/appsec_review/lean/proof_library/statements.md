All names are in the namespace `CxxProof`. In a rule `wp_…`, the text after the last colon is the step
`x` for which the rule proves `wp x Q E m`; `Q` is what the rest of the function needs. Implicit
arguments are left out, and `(hb)` is `(hb : Blk m b K A n)`. `[e ha]` are side conditions that are
proved by themselves; if one is not, Lean shows it, and `(ha := proof)` gives it. After `--` follows
what a declaration is for, and after `Also` the names of similar ones for other operations or facts.
`m` is a `Mem`, `b` and `c` are a `BlockId`, `o` and `p` offsets (`Int`), `A` is an alignment.
# CxxProof.Exec
structure Ends where threw : Ptr → Mem → Prop := fun _ _ => False; aborted : String → Mem → Prop := fun _ _ => False -- How a run may end other than by returning: `threw p m` or `aborted w m`. What is left out is excluded: `{}` allows only a normal return.
def wp x Q E m -- `x` started in `m` returns with `Q`, or ends otherwise as `E` accepts. Undefined behavior is never accepted.
tactic cxx_step -- One step: `cxx_step rule args with x ⟨y, z⟩` applies the rule to the first operation and names, as `rintro` does, what it tells about the result. The goal is then the rest of the function.
tactic cxx_let -- Takes `let x := v` at the start of the rest of a function: `cxx_let x hx` gives `hx : x = v`.
wp_returns (h : wp x Q {} m) : ∃ a m', x m = .ok a m' ∧ Q a m' -- From `wp` to a statement that accepts only a normal return.
wp_cases (h : wp x Q E m) : (∃ a m', x m = .ok a m' ∧ Q a m') ∨ (∃ p m', x m = .threw p m' ∧ E.threw p m') ∨ ∃ w m', x m = .aborted w m' ∧ E.aborted w m' -- The same for a statement that also accepts an exception or a stop.
wp_mono (h : wp x Q E m) (hq : ∀ a m', Q a m' → Q' a m') (ht : ∀ p m', E.threw p m' → E'.threw p m') (ha : ∀ w m', E.aborted w m' → E'.aborted w m') : wp x Q' E' m -- Weakens what a lemma about a function gives.
wp_imp (h : wp x Q E m) (hq : ∀ a m', Q a m' → Q' a m') : wp x Q' E m -- A call of a function that has a lemma `h`: `cxx_step wp_imp h with r m' ⟨h1, h2⟩`.
wp_pure (a : α) : wp (pure a : M α) Q E m = Q a m -- The end of a function: its result.
wp_invoke (x : M α) (ok : α → M β) (un : Ptr → M β) : wp (M.invoke x ok un) Q E m = wp x (fun a m' => wp (ok a) Q E m') { E with threw := fun p m' => wp (un p) Q E m' } m -- A call in a `try`, or one with a cleanup. `un` runs if it throws.
wp_throwPtr (p : Ptr) : wp (M.throwPtr p : M α) Q E m = E.threw p m -- An exception that goes on to the caller.
wp_withFrame (x : M α) : wp (withFrame x) Q E m = wp x (fun a m' => Q a (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m -- The body of a function with a stack frame.
wp_if (h1 : c → wp x Q E m) (h2 : ¬c → wp y Q E m) : if c then x else y -- A branch, as two goals.
wp_of_ok (h : x m = .ok a m') (q : Q a m') : x -- A step whose outcome is known.
wp_loop (I : Nat → σ → Mem → Prop) (h : ∀ k next s m, I k s m → (∀ k' s' m', k' < k → I k' s' m' → wp (next s') Q E m') → wp (step next s) Q E m) : ∀ fuel k s m, I k s m → k < fuel → wp (M.loop step fuel s) Q E m -- A loop. `I k s m` holds before a round with the loop variables `s`, and `k` gets smaller with each round. The fuel has to be larger than `k` at the start.
# CxxProof.Numbers
tactic cxx_num -- Proves facts about machine integers from the context: comparisons, `toNat`, `toInt`, sums, differences, changes of width, literals. The widths have to be numbers. It does not know products of two variables, bit operations or shifts by a variable.
wp_addS (q : ∀ r, r = x + y → r.toInt = x.toInt + y.toInt → Q r m) [h] : addS x y s -- Signed addition. All rules for arithmetic have this form: `with r _ h` keeps the goal small in a long function, `with _ rfl h` keeps the expression. Prove larger calculations as lemmas of their own. Also wp_subS, wp_mulS, wp_addU, wp_subU, wp_mulU, wp_udivC, wp_uremC, wp_sdivC, wp_sremC, wp_shlC, wp_lshrC, wp_ashrC.
wp_sdivExact (k : Int) (q : ∀ r, r = x.sdiv y → r.toInt = k → Q r m) [h hy] : sdivExact x y s -- The number of elements between two pointers.
and_le (x y : BitVec w) : (x &&& y).toNat ≤ y.toNat -- Masking makes a number no larger than the mask.
or_lt (hx : x.toNat < 2 ^ k) (hy : y.toNat < 2 ^ k) : (x ||| y).toNat < 2 ^ k -- Two numbers below `2 ^ k`, combined with `|`.
b2i_lt (c : Bool) : (b2i w c).toNat < 2 -- A `bool` stored as a number. Also b2i_ne.
toInt_nonneg (h : 0 ≤ x.toInt) : x.toInt = x.toNat -- The value with and without a sign. Also toInt_small.
# CxxProof.Frame
def rank : BlockId → Int; | .dyn n => n; | _ => -1 -- The number of a block, or -1 for global storage. Tells blocks apart.
def Old m b := m.block? b ≠ none -- `m` has the block `b`.
def byteAt m b i : Byte -- The byte at offset `i` of the block `b`, `.undef` outside it.
def Blk m b K A n := ∃ bl, m.block? b = some bl ∧ bl.live = true ∧ bl.kind = K ∧ bl.align = A ∧ bl.data.size = n -- `b` is a live block of kind `K`, aligned to `A`, with `n` bytes.
def Local m b A n := ∃ bl, m.block? b = some bl ∧ bl.kind = .stack ∧ bl.align = A ∧ bl.data.size = n -- `b` is a local variable, whether or not its lifetime has begun.
structure Has m b o xs where old : 0 < xs.length → Old m b; byte : ∀ i : Nat, i < xs.length → byteAt m b (o + i) = xs.getD i .undef -- From offset `o` on, the block `b` holds the bytes `xs`.
structure Nums m b o k where old : 0 < k → Old m b; byte : ∀ i : Nat, i < k → ∃ v, byteAt m b (o + i) = .val v -- The `k` bytes from offset `o` on are numbers.
def outside b o k : BlockId → Int → Prop := fun b' i => b' ≠ b ∨ i < o ∨ o + k ≤ i -- Every byte except the `k` bytes from offset `o` of `b` on.
structure Same P m m' -- The bytes described by `P` are the same in both memories, as are kind, size, alignment and life of their blocks. It says nothing about blocks that `m` does not have.
def Quiet m m' := Same (fun _ _ => True) m m' -- Everything that `m` holds is unchanged in `m'`. There may be new blocks.
tactic cxx_side -- Closes side conditions: ranges and alignment by `omega` or `cxx_num`, different blocks by a hypothesis `b ≠ c` or by `rank`.
Blk.of (h : m.block? b = some bl) (hl : bl.live = true) : Blk m b bl.kind bl.align bl.data.size -- Turns what a claim says about a block into `Blk`.
Blk.rank (h : Blk m b K A n) : rank b < m.dyn.size -- Put this into the context for each block of a parameter: `cxx_side` uses it to tell blocks apart. Also Local.rank.
Blk.local (h : Blk m b .stack A n) : Local m b A n -- A live local variable, for the end of its lifetime.
Same.trans (s : Same P1 m m1) (s' : Same P2 m1 m2) [h1 h2] : Same P m m2 -- Two steps after another. `P` has to be left alone by both.
Blk.same (h : Blk m b K A n) (s : Same P m m') [hp] : Blk m' b K A n -- Carries a fact over a step that leaves its bytes alone. `cxx_keep` does this for many facts. Also Local.same, Has.same, Nums.same, Text.same, Str.same.
Has.at (h : Has m b o xs) [e] : Has m b o' xs -- Writes the offset or range in another way. Also Nums.at.
Nums.sub (h : Nums m b o k) [h0 h1] : Nums m b o' k' -- A part of an initialized range.
Nums.join (h : Nums m b o k) (h' : Nums m b o' k') [e] : Nums m b o (k + k') -- Two ranges in a row.
Has.nums (h : Has m b o (leBytes k v)) : Nums m b o k -- A stored number is initialized.
Nums.value (h : Nums m b o k) : ∃ v : BitVec (8 * k), Has m b o (leBytes k v) -- Gives a name to the number that initialized bytes hold.
Has.bound (h : Has m b o xs) (hb) (hx : ∀ x ∈ xs, x ≠ .undef) (hl : 0 < xs.length) : 0 ≤ o ∧ o + xs.length ≤ n -- Bytes that are not indeterminate lie inside their block. Also Nums.bound.
Nums.write (h : Nums m b o k) (s : Same (outside b o' k') m m') (h' : Nums m' b o' k') : Nums m' b o k -- Carries an initialized range over a step that writes numbers to a part of it.
Same.pop (s : Same P m m') : Same P m (m'.popFrame m.dyn.size) -- After a function with a frame has been left. Its end is often `exact (q.trans s).pop`. Also Has.pop, Nums.pop.
Blk.pop (h : Blk m b K A n) [hk] : Blk (m.popFrame base) b K A n -- A block of the caller, or one that is not on the stack, after the function has been left.
# CxxProof.Memory
tactic cxx_keep -- Moves facts over a step: `cxx_keep s at h1 h2` is `replace h1 := h1.same s` and so on, for `Blk`, `Local`, `Has` and `Nums`. Use it after every step that changes memory.
wp_loadInt (hb) (h : Has m b o' (leBytes k v)) (q : Q v m) [e ha hk] : loadInt k (.loc b o) al s -- Reads a stored number whose value is known. Also wp_loadPtr.
wp_loadNum (hb) (h : Nums m b o' k') (q : ∀ v : BitVec (8 * k), Has m b o (leBytes k v) → Q v m) [e ha hk] : loadInt k (.loc b o) al s -- Reads a number of which only is known that it is initialized, and gives it a name.
wp_storeInt (hb) (q : ∀ m', Has m' b o (leBytes k v) → Same (outside b o k) m m' → Q () m') [hr ha hw] : storeInt k (.loc b o) v al s -- Stores a number. Also wp_storePtr.
wp_alloca (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b .stack al n → Quiet m m' → Q (.loc b 0) m') : alloca n al -- A new local variable, alive and with indeterminate bytes.
wp_lifetimeStart (h : Local m b A n) (q : ∀ m', Blk m' b .stack A n → Same (fun b' _ => b' ≠ b) m m' → Q () m') : lifetimeStart (.loc b o) s -- The lifetime of a local variable begins or ends. After the end only `Local` is left of `Blk`. Also wp_lifetimeEnd.
wp_ptrAdd (hb) (q : Q (.loc b (o + d)) m) [h] : ptrAdd (.loc b o) d s -- Moves a pointer inside its object. `wp_ptrIndex` has no side condition: the access that follows checks the range. Also wp_ptrIndex, wp_ptrField.
wp_checkIndex (q : Q () m) [h] : checkIndex i n false s -- Checks of an index, a reference and a stored `bool`. Also wp_checkIndexEnd, wp_checkRef, wp_checkBool.
wp_ptrDiff (q : ∀ r, r = BitVec.ofInt 64 (i - j) → (-2 ^ 63 ≤ i - j ∧ i - j < 2 ^ 63 → r.toInt = i - j) → Q r m) : ptrDiff (.loc b i) (.loc b j) s -- The distance of two pointers into one object.
wp_ptrEq (q : Q (i == j) m) : ptrEq (.loc b i) (.loc b j) s -- Compares two pointers into one object, or one with null. Also wp_ptrRel, wp_ptrEq_null, wp_null_ptrEq.
# CxxProof.Copy
structure Moved m c p m' b o k where old : 0 < k → Old m' b; byte : ∀ i : Nat, i < k → byteAt m' b (o + i) = byteAt m c (p + i) -- The `k` bytes from offset `o` of `b` on in `m'` are those from offset `p` of `c` on in `m`.
Moved.nums (h : Moved m c p m' b o k) (hx : Nums m c p' k') [e] : Nums m' b (o + (p' - p)) k' -- The copy is initialized where the original is, and holds the same bytes. Also Moved.has.
Has.part (h : Has m b o xs) (i k : Nat) : Has m b (o + i) ((xs.drop i).take k) -- A part of known bytes.
Has.nums_fill (h : Has m b o (List.replicate k (.val u))) : Nums m b o k -- The bytes that `memset` wrote are initialized.
Has.zero (h : Has m b o (List.replicate k (.val 0#8))) [e] : Has m b o' (leBytes k' (0#w)) -- Zeroed bytes hold the number 0. Also Has.null.
wp_memcpy (hd : Blk m b K A n) (hs : Blk m c K' A' n') (q : ∀ m', Moved m c p m' b o N.toNat → Same (outside b o N.toNat) m m' → Q () m') [hr hr' hn hl hl' hw] : Libc.memcpy (.loc b o) (.loc c p) N dl sl s -- `memcpy` and `memmove`. Only `memcpy` needs `hn`: the ranges do not overlap. Also wp_memmove.
wp_memset (hd : Blk m b K A n) (q : ∀ m', Has m' b o (List.replicate N.toNat (.val u)) → Same (outside b o N.toNat) m m' → Q () m') [hr hl hw] : Libc.memset (.loc b o) u N dl s -- `memset`.
wp_copyParam (hs : Blk m c K A n) (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b .stack al k → Moved m c p m' b 0 k → Quiet m m' → Q (.loc b 0) m') [hr] : copyParam (.loc c p) k al s -- The callee's own copy of a struct that is passed by value.
# CxxProof.Calls
wp_opNew (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b K 16 N.toNat → Quiet m m' → Q (.loc b 0) m') (t : m.oom ≠ (fun _ _ => false) → ∀ p m', Quiet m m' → E.threw p m') : Libc.opNew K N s -- `operator new`: a new heap object, or `std::bad_alloc`. The second case is impossible (`absurd rfl`) if the statement assumes that every allocation succeeds. Also wp_malloc.
wp_opDelete (hb) (q : ∀ m', Same (fun b' _ => b' ≠ b) m m' → Q () m') [e hk] : Libc.opDelete K (.loc b o) s -- Releases a heap object. Only facts about other blocks remain. Also wp_opDeleteSized, wp_free.
wp_opDelete_null (q : Q () m) : Libc.opDelete K .null s -- Releasing null does nothing. Also wp_opDeleteSized_null, wp_free_null.
wp_throwStd (t : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b (.exn ty) 16 0 → Quiet m m' → E.threw (.loc b 0) m') : Libc.throwStd ty s : M α -- The standard library throws an exception of type `ty`.
wp_aborted (a : E.aborted w m) : M.aborted w : M α -- The program ends here. Also for `Libc.abort`, `Libc.terminate`, `Libc.noreturn`.
wp_ext_int (h : R (e f args m)) (q : ∀ v m', R (.ok (.int w v) m') → Q v { m' with calls := m.calls + 1 }) [t a i u k o] : e.int w f args s -- A call to an outside function. `h` is what the statement assumes about it: `hext m … covered`. `R` says how the call may end, and `q`, `t` and `a` get it for each end. Also wp_ext_ptr, wp_ext_bool, wp_ext_unit.
# CxxProof.Constants
blk_ofNats (h : m.block? b = some (Block.ofNats A l)) [hn] : Blk m b .const A n -- A constant that the model lists, as numbers or, with addresses in it, as parts. `h` comes from the assumption about the constants. Also blk_ofParts.
has_ofNats (h : m.block? b = some (Block.ofNats A l)) : Has m b 0 (l.map fun v => if v < 256 then .val (BitVec.ofNat 8 v) else .undef) -- Its bytes. `Has.part` takes an address out of `has_ofParts`. Also has_ofParts.
nums_ofNats (h : m.block? b = some (Block.ofNats A l)) [hl hn] : Nums m b 0 n -- It has only numbers, to read one at an unknown index.
blk_state (h : m.hasState st = true) [hx] : Blk m (.glob x.name) x.kind x.align x.size -- A variable that exists for the whole run, from `m.hasState state = true`. Fits `Blk m (.glob name) .global align size`.
# CxxProof.Strings
structure Text m b o (r : List (BitVec 8)) where has : Has m b o (r.map Byte.val ++ [Byte.val 0#8]); nonzero : ∀ x ∈ r, x ≠ 0#8 -- The text `r` begins at offset `o` of the block `b`, and a zero follows it.
Text.of (h : Nums m b o L) (h0 : ∀ i : Nat, i < L → byteAt m b (o + i) ≠ .val 0#8) (he : Has m b (o + L) [.val 0#8]) : ∃ r, r.length = L ∧ Text m b o r -- Text that was read byte by byte: `L` numbers other than zero, then a zero.
wp_loadChar (hb) (h : Text m b o r) (q : ∀ v, v = r.getD (i - o).toNat 0#8 → (v = 0#8 ↔ i = o + r.length) → Q v m) [e] : loadInt 1 (.loc b i) 1 s -- Reads one character of a text, or the zero after it.
wp_strlen (hb) (h : Text m b o r) (q : ∀ v : BitVec 64, (r.length < 2 ^ 64 → v.toNat = r.length) → Q v m) [hl] : Libc.strlen (.loc b o) sl s -- `strlen`.
structure Str m b o p N where data : Has m b o (ptrBytes p); size : Has m b (o + 8) (leBytes 8 (N : BitVec (8 * 8))) -- The `std::string` at offset `o` of the block `b` has `N` characters at `p`.
wp_string_size (hb) (h : Str m b o p N) (q : Q N m) [ha] : StdString.size (.loc b o) s -- `size()`, `empty()`, `data()`, `c_str()`, `begin()` of a `std::string`. Also wp_string_empty, wp_string_data, wp_string_begin.
wp_string_index (hb) (h : Str m b o (.loc c i) N) (hc : Blk m c K' A' n') (q : Q (.loc c (i + x.toNat)) m) [hx hi ha] : StdString.index (.loc b o) x s -- `operator[]` and `end()` of a `std::string`. The position may be the size. Also wp_string_end.
wp_string_isLocal (hb) (h : Str m b o p N) (y : p = .loc b (o + 16) → Q true m) (f : p ≠ .loc b (o + 16) → Q false m) [hN ha] : StdString.isLocal (.loc b o) p s -- Whether the characters are inside the object. Then there are at most 15.
wp_string_dtor_heap (hb) (h : Str m b o (.loc c i) N) (hC : Has m b (o + 16) (leBytes 8 (C : BitVec (8 * 8)))) (hc : Blk m c .new A' n') (q : ∀ m', Same (fun b' _ => b' ≠ c) m m' → Q () m') [ne hi hn ha] : StdString.dtor (.loc b o) s -- The destructor, with the characters on the heap and the capacity `C`, or for `_local` inside the object. Also wp_string_dtor_local.
wp_string_compare (hb) (h : Str m b o (.loc c i) N) (hc : Blk m c K' A' n') (hv : Nums m c i N.toNat) (hd : Blk m d L B k) (h' : Str m d t (.loc e j) M) (he : Blk m e L' B' k') (hw : Nums m e j M.toNat) (q : ∀ v m', Quiet m m' → Q v m') [hi hj ha ht] : StdString.compareStr (.loc b o) (.loc d t) s -- `compare`, `==` or `<` of two `std::string`s.
# CxxProof.Statements
returned_of (h : wp x Q {} m) : returned' (x m) Q -- From `wp` to what a statement claims. Also returnedOrThrew_of, returnedOrStopped_of, ended_of.
of_readable (h : readable' m p l = true) : ∃ b o K A n, p = .loc b o ∧ Blk m b K A n ∧ 0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n -- `l` readable bytes at `p`: names the block and the offset. `of_writable` also gives `K.writable = true`. Also of_writable.
readable_of_length (h : (length' m p).isSome = true) : readable' m p 1 = true -- For `of_readable`, from another condition on `p`. Also readable_of_plain, readable_of_initialized, readable_of_number, readable_of_pointer.
of_owned (h : owned' K m p = true) : ∃ b A n, p = .loc b 0 ∧ Blk m b K A n -- `p` is the start of a live object of the kind `K`. Also of_heap.
of_created (h : created' m m' p = true) : ∃ b K A n, p = .loc b 0 ∧ Blk m' b K A n ∧ m.dyn.size ≤ rank b -- An object that is new in `m'`.
readable_iff (hb) : readable' m (.loc b o) l = true ↔ 0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n -- What a statement says about a pointer into a known block, as facts for `omega`. Also writable_iff, aligned_iff, owned_iff, separate_iff.
of_distance (h : (distance' m p q).isSome = true) : ∃ b i j K A n, p = .loc b i ∧ q = .loc b j ∧ Blk m b K A n ∧ (0 ≤ i ∧ i ≤ n ∧ 0 ≤ j ∧ j ≤ n) ∧ distance' m p q = some (j - i) -- Both pointers lead into one object.
plain_iff (hb) : plain' m (.loc b o) l = true ↔ (0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n) ∧ Nums m b o l.toNat -- The bytes are numbers.
initialized_iff (hb) : initialized' m (.loc b o) l = true ↔ (0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n) ∧ ∀ i, o ≤ i → i < o + l → byteAt m b i ≠ .undef -- The bytes are numbers or parts of a pointer.
of_number (hb) (h : (number' m (.loc b o) l).isSome = true) : ∃ v : BitVec (8 * l), Has m b o (leBytes l v) ∧ number' m (.loc b o) l = some v.toNat -- Names the number in `l` bytes. The second part is for `simp only`, where the statement uses it.
number_eq (h : Has m b o (leBytes l v)) (hb) [hn] : number' m (.loc b o) l = some (v.toNat % 2 ^ (8 * l)) -- The other way, for a claim or for the conditions of an outside function. Also pointer_eq, length_eq.
of_pointer (hb) (h : (pointer' m (.loc b o)).isSome = true) : ∃ q, Has m b o (ptrBytes q) ∧ pointer' m (.loc b o) = some q -- Names the stored pointer.
of_length (hb) (h : (length' m (.loc b o)).isSome = true) : ∃ r, Text m b o r ∧ (0 ≤ o ∧ o + (r.length + 1 : Nat) ≤ n) ∧ length' m (.loc b o) = some r.length -- Names the text.
lacks_iff (h : Text m b o r) (hb) : lacks' m (.loc b o) c = true ↔ ∀ x ∈ r, (x.toNat : Int) ≠ c -- The text has no character `c`.
constant_at (h : (l.all fun (name, block) => m.glob.lookup name == some block) = true) (i : Nat) [hx] : m.block? (.glob x.1) = some x.2 -- Entry `i` of the constants, from the assumption about them. Then `blk_ofNats` and the like.
same_taken [ho hk] : Same (outside b o n) m (taken' m m' (.loc b o) l) -- What an outside function leaves unchanged, for each operation in its answer. Also same_takenIf, same_errno, same_grown, same_released.
same_answer (e : m' = { x with calls := a }) (s : Same P m x) : Same P m { m' with calls := a' } -- The same for the whole call: `e` comes from the answer that `wp_ext_int` and the like give, and `s` from `same_taken` and so on.
taken_eq (h : Has a b o xs) (hb : Blk a b K A n) [ho hn] : taken' m a (.loc b o) l = m.write b o.toNat xs -- To show that an outside function can answer, take `a := m.write b o.toNat xs`.
written (hb) (xs : List Byte) [h] : Has (m.write b o.toNat xs) b o xs ∧ Same (outside b o xs.length) m (m.write b o.toNat xs) -- What that memory holds.
def Chain n low size each i := ∃ f, walk' n low size each false f i = true -- From the entry at `i` on, whole entries fill the first `n` bytes. `low` is the smallest size of an entry.
Chain.of (h : chained' n low size each = true) : Chain n.toNat low size each 0 -- What holds before the first round over the entries.
Chain.step (h : Chain n low size each i) (hi : i ≠ n) : (i + low ≤ n ∧ each i = true ∧ low ≤ size i ∧ i + size i ≤ n) ∧ Chain n low size each (i + (size i).toNat) -- One round: the entry at `i` fits, and the rest is a chain again.
chained_push (h : chained' n low size each = true) (hs : size n.toNat = s) (he : each n.toNat = true) [h0 hl] : chained' (n + s) low size each = true -- Appends an entry of `s` bytes.
chained_congr (h : chained' n low size each = true) (hc : ∀ i : Nat, i + low ≤ n → size' i = size i ∧ each' i = each i) : chained' n low size' each' = true -- Carries a chain over the step that wrote the new entry.
unchanged_of (hb) (hb' : Blk m' b K A n) (s : Same P m m') [hr hp] : unchanged' m m' (.loc b o) l = true -- Bytes that a step leaves alone, for a claim. Also compared_of.
