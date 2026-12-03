# Pwnable — khai thác nhị phân & memory corruption (mức chuyên gia)

Dùng khi target là **mã native (C/C++/Rust-unsafe/Go-cgo/assembly)**, **binary**,
service chạy socket/stdin, parser nhị phân, hoặc **CTF pwn**. Đây là lớp mà grep
sink web không chạm tới: lỗ hổng nằm ở quản lý bộ nhớ, kiểu, và vòng đời con trỏ.

Nguyên tắc vẫn giữ: mỗi finding `confirmed` phải có **primitive cụ thể** (read/
write/where-what) + **đường tới control luồng thực thi** + **PoC dựng được**
(script pwntools hoặc input mẫu). Nếu một mắt xích phụ thuộc runtime/mitigation
không xác định được từ nguồn → `needs_validation` (xem
`verification-and-coverage.md`).

## Mục lục
1. Trinh sát binary (checksec + mitigations)
2. Các lớp lỗ hổng & cách soi trong source
3. Grep sink nguy hiểm (C/C++)
4. Heap exploitation (glibc) — primitive theo kỹ thuật
5. Từ primitive → RIP/RCE
6. Target binary-only (reversing)
7. PoC mẫu (pwntools)
8. Phân cấp severity cho pwn

---

## 1. Trinh sát binary (bắt buộc trước khi kết luận exploitability)

```bash
checksec --file=./target        # NX, PIE, RELRO, Canary, FORTIFY
file ./target; readelf -d ./target | grep -Ei 'BIND_NOW|RELRO'
strings -a ./target | grep -i 'glibc|GCC'      # đoán libc version
```
Mitigation quyết định đường khai thác (ghi vào finding):

| Mitigation | Ảnh hưởng | Vượt bằng |
|---|---|---|
| **Canary (stack cookie)** | chặn stack smash tuần tự | leak canary (format string/OOB read), hoặc overwrite không qua canary (ghi trực tiếp) |
| **NX / DEP** | stack không thực thi | ROP / ret2libc / ret2dlresolve |
| **PIE** | base ngẫu nhiên | leak một địa chỉ .text, tính offset |
| **ASLR** | libc/heap/stack ngẫu nhiên | leak libc (GOT/puts), hoặc partial overwrite |
| **Full RELRO** | GOT read-only | không ghi GOT → chuyển sang hook/`_IO_FILE`/exit handlers |
| **FORTIFY (`_chk`)** | chặn một số overflow biết size | tìm đường không qua `_chk` |

## 2. Các lớp lỗ hổng & cách soi trong source

- **Stack buffer overflow** — buffer cố định + copy độ dài do input điều khiển
  (`gets`, `strcpy`, `sprintf`, `scanf("%s")`, `memcpy(dst, src, user_len)`),
  vòng lặp đọc không chặn biên, off-by-one ở điều kiện `<=`.
- **Heap overflow** — `malloc(n)` rồi ghi quá `n`; `n` tính từ input
  (`malloc(count*size)` tràn số → cấp nhỏ, ghi lớn).
- **Use-After-Free (UAF)** — con trỏ còn dùng sau `free`; thiếu gán `NULL`; hai
  đường sở hữu cùng một chunk (double ownership).
- **Double free** — `free(p)` hai lần; free trên con trỏ không phải đầu chunk.
- **Off-by-one / null-byte poison** — ghi dư 1 byte (thường `\x00`) đè size field
  chunk kế → overlapping chunks.
- **Format string** — `printf(user)` thay vì `printf("%s", user)` → `%n` ghi tùy
  ý, `%p/%s` đọc tùy ý (arbitrary read/write primitive mạnh).
- **Integer issues** — tràn/âm hóa khi tính kích thước/chỉ số; `int` cho length
  rồi dùng như `size_t`; so sánh dấu/không dấu sai → OOB.
- **OOB read/write** — chỉ số mảng từ input không kiểm biên (cả âm).
- **Type confusion** — union/cast sai, vtable/đối tượng C++ bị nhầm kiểu.
- **Uninitialized memory** — dùng biến/struct chưa khởi tạo → leak stack/heap.
- **Race / TOCTOU** — kiểm tra rồi dùng tách rời ở tài nguyên chia sẻ, signal
  handler không async-signal-safe, double-fetch từ user→kernel.
- **Command exec** — `system`/`popen`/`execlp` với chuỗi có input.

Với mỗi lớp: xác định **ai điều khiển cái gì** (độ dài? nội dung? chỉ số? thời
điểm free?), rồi **primitive thu được** (OOB-write bao nhiêu byte, where-what tùy
ý tới đâu, leak gì).

## 3. Grep sink nguy hiểm (C/C++)

```
# copy/format không chặn biên
rg -n -e "\bgets\s*\(|\bstrcpy\s*\(|\bstrcat\s*\(|\bsprintf\s*\(|\bvsprintf\s*\("
rg -n -e "\bscanf\s*\(.*%s|\bsscanf\s*\(.*%s|\bfscanf\s*\(.*%s"
rg -n -e "\bmemcpy\s*\(|\bmemmove\s*\(|\bstrncpy\s*\(|\bstrncat\s*\(|\bread\s*\("  # kiểm biến length
# format string
rg -n -e "printf\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)|fprintf\s*\([^,]+,\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)|snprintf\s*\([^,]+,[^,]+,\s*[a-zA-Z_]"
rg -n -e "syslog\s*\(|err\s*\(|warn\s*\("
# heap lifecycle
rg -n -e "\bfree\s*\(|\bmalloc\s*\(|\brealloc\s*\(|\bcalloc\s*\(|new\b|delete\b"
# nguy hiểm khác
rg -n -e "\balloca\s*\(|\bVLA|\[\s*[a-z_]+\s*\]\s*;\s*//|system\s*\(|popen\s*\(|exec[lv]"
rg -n -e "\bstrlen\s*\(.*\)\s*[-+]|\(int\)\s*|\(short\)\s*"      # ép kiểu / tính toán size
```
**Flag chưa phải finding** — phải trace: input có tới được không? length/chỉ số
có bị kiểm biên ở đâu đó không? FORTIFY có biến `strcpy`→`__strcpy_chk` không?

## 4. Heap exploitation (glibc) — primitive theo kỹ thuật

Xác định **phiên bản glibc** trước (hành vi tcache khác nhau). Các kỹ thuật kinh
điển và điều kiện source cần có:

- **tcache poisoning** (glibc ≥2.26) — UAF/overflow sửa `fd` của chunk trong
  tcache → `malloc` trả con trỏ tùy ý (arbitrary alloc). ≥2.32 có **safe-linking**
  (fd bị mã hóa `ptr ^ (addr>>12)`) → cần leak heap base để giả `fd`.
- **tcache double-free** — free 2 lần vào cùng tcache bin → cấp phát trùng.
- **fastbin dup** — double free fastbin, phá `size` check → overlapping.
- **unsorted bin leak** — chunk vào unsorted để lại con trỏ `main_arena` → leak
  libc.
- **unlink / overlapping chunks** — off-by-null đè `prev_size`/`size` → hợp nhất
  giả → đè con trỏ.
- **House of …** (Force/Orange/Einherjar/Rabbit/Botcake…) — chọn theo primitive
  có sẵn (chỉ 1 overflow? UAF? arbitrary free?).
- **largebin attack** — ghi một giá trị lớn vào địa chỉ tùy ý (ví dụ ghi
  `_IO_list_all`).

Với mỗi kỹ thuật, finding phải nêu: primitive khởi đầu → bước biến đổi metadata →
primitive thu được (arbitrary write where-what).

## 5. Từ primitive → RIP/RCE

- **Stack**: overwrite saved return → ROP chain. Thiếu gadget → `ret2libc`
  (`system("/bin/sh")`), `ret2dlresolve` (không cần leak), `ret2csu`.
- **GOT overwrite** (Partial/No RELRO): đè entry GOT của hàm sắp gọi → `system`.
- **Hooks** (glibc <2.34): `__free_hook`/`__malloc_hook`/`__realloc_hook` →
  one_gadget. **≥2.34 đã bỏ hooks** → chuyển hướng:
- **`_IO_FILE` / FSOP**: giả `_IO_FILE` vtable (`_IO_str_jumps`, house of
  apple2…) → gọi khi `exit`/`fflush`.
- **exit handlers**: `__run_exit_handlers` / `tls_dtor_list` (có `PTR_MANGLE`).
- **one_gadget**: `one_gadget ./libc.so.6` để tìm gadget thỏa ràng buộc.

Ghi rõ **điều kiện runtime** (phiên bản libc, có leak được không). Nếu libc
version/offset không suy ra được từ repo → `needs_validation` (blocker: "cần
libc build thực tế của môi trường deploy").

## 6. Target binary-only (không có source)

Khi chỉ có binary (CTF/firmware):
```bash
checksec; one_gadget ./libc.so.6; ROPgadget --binary ./target | head
objdump -d -M intel ./target | less          # hoặc Ghidra/IDA để decompile
strace/ltrace ./target                        # hành vi runtime (trong sandbox)
```
- Decompile (Ghidra headless / `r2`/`cutter`) → dựng lại luồng, định vị hàm đọc
  input và cách nó dùng length.
- Dùng **gdb + pwndbg/gef** để xác minh offset (cyclic/`cyclic -l`), xem heap
  (`vis`, `heap`, `bins`).
- Nếu được phép chạy: **chỉ trong sandbox cô lập** (không mạng, giới hạn tài
  nguyên, dummy data) — xem quy tắc execution-safety; không chạy binary lạ ngoài
  sandbox.

## 7. PoC mẫu (pwntools)

Finding pwn dùng **script khai thác** thay cho HTTP request. Khung tối thiểu:

```python
from pwn import *
context.binary = elf = ELF('./target')
libc = ELF('./libc.so.6')            # nếu cần
# p = process('./target')            # local, trong sandbox
# p = remote('host', 1337)           # khi được phép & có thẩm quyền

off = 72                             # offset tràn, xác minh bằng cyclic
# Bước 1: leak (ví dụ leak libc qua puts(GOT))
# Bước 2: tính base libc = leak - libc.symbols['puts']
# Bước 3: ROP → system("/bin/sh")
rop = ROP(elf)
payload = flat({off: rop.chain()})
# p.sendline(payload); p.interactive()
```
Trong báo cáo ghi: offset (cách tìm), từng primitive, chain cuối, kết quả quan
sát (shell/`id`/đọc flag trên **dummy target**). **Minimum-effect**: dừng ở bằng
chứng control luồng thực thi (ví dụ gọi được hàm đích / shell trên bản dummy),
không tạo payload phá hoại.

## 8. Phân cấp severity cho pwn

- **Critical** — RCE không cần auth (service nhận input từ xa → shell), hoặc
  memory-corruption dẫn tới chiếm quyền với điều kiện thực tế.
- **High** — control luồng thực thi đã chứng minh (RIP control) nhưng cần điều
  kiện (local, hoặc cần leak chưa có sẵn), hoặc arbitrary read/write mạnh.
- **Medium** — OOB/crash có kiểm soát nhưng chưa thành RIP, hoặc DoS tin cậy.
- **Low/Info** — crash không kiểm soát được / cần điều kiện phi thực tế.

Theo minimum-effect: **không "nâng" crash thành RCE** nếu chưa chứng minh được
control luồng thực thi.
