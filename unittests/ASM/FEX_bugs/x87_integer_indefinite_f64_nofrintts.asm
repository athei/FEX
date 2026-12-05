%ifdef CONFIG
{
  "Env": { "FEX_X87REDUCEDPRECISION" : "1", "FEX_HOSTFEATURES": "disablefrintts" },
  "RegData": {
    "XMM0": ["0x8000000000000000", "0x8000000000000000"],
    "XMM1": ["0x8000000000000000", "0x8000000000000000"],
    "XMM2": ["0x8000000000000000", "0x8000000000000000"],
    "XMM3": ["0x8000000080000000", "0x8000000080000000"],
    "XMM4": ["0x8000000080000000", "0x8000000080000000"],
    "XMM5": ["0x8000000080000000", "0x7fffffff80000000"],
    "XMM6": ["0x8000800080008000", "0x8000800080008000"],
    "XMM7": ["0x7fff800080008000", "0x0000000000000000"],
    "XMM8": ["0x8000000000000000", "0x8000000000000000"],
    "XMM9": ["0x8000000000000000", "0x8000000000000000"]
  }
}
%endif

; x87_integer_indefinite.asm at reduced precision, with NaN, and with FIST,
; FISTP and FISTTP. NaN and values out of range store the integer indefinite
; value, the lowest integer of the size. FEX converted them with fcvtzs, which
; gives 0 for NaN and saturates. The last value of each 16-bit and 32-bit group
; rounds to nearest out of range but truncates into it.
;
; x87_integer_indefinite_f64.asm without FRINTTS: the conversions compare with
; 2^31 and 2^63 and select the integer indefinite value.

%macro fist_pop 3
  fld qword [rel %3]
  %1 %2 [rdi]
  fstp st0
  add rdi, %{2}_size
%endmacro

%macro fistp_one 3
  fld qword [rel %3]
  %1 %2 [rdi]
  add rdi, %{2}_size
%endmacro

; The fld in a block before the store, so that the x87 pass reads the value
; on its slow path.
%macro fistp_slow 3
  fld qword [rel %3]
  jmp %%store
%%store:
  %1 %2 [rdi]
  add rdi, %{2}_size
%endmacro

word_size equ 2
dword_size equ 4
qword_size equ 8

fninit

; 64-bit, 6 values
lea rdi, [rel .res64]
fistp_one fistp, qword, .nan
fistp_one fistp, qword, .big64
fistp_one fistp, qword, .small64
fistp_one fisttp, qword, .nan
fistp_one fisttp, qword, .big64
fistp_one fisttp, qword, .small64

; 32-bit, 12 values
lea rdi, [rel .res32]
fist_pop fist, dword, .nan
fist_pop fist, dword, .big32
fist_pop fist, dword, .small64
fist_pop fist, dword, .edge32
fistp_one fistp, dword, .nan
fistp_one fistp, dword, .big32
fistp_one fistp, dword, .small64
fistp_one fistp, dword, .edge32
fistp_one fisttp, dword, .nan
fistp_one fisttp, dword, .big32
fistp_one fisttp, dword, .small64
fistp_one fisttp, dword, .edge32

; 16-bit, 12 values
lea rdi, [rel .res16]
fist_pop fist, word, .nan
fist_pop fist, word, .big16
fist_pop fist, word, .small16
fist_pop fist, word, .edge16
fistp_one fistp, word, .nan
fistp_one fistp, word, .big16
fistp_one fistp, word, .small16
fistp_one fistp, word, .edge16
fistp_one fisttp, word, .nan
fistp_one fisttp, word, .big16
fistp_one fisttp, word, .small16
fistp_one fisttp, word, .edge16

; 64-bit on the slow path, 4 values
lea rdi, [rel .res64_slow]
fistp_slow fistp, qword, .nan
fistp_slow fistp, qword, .big64
fistp_slow fisttp, qword, .nan
fistp_slow fisttp, qword, .big64

movdqu xmm0, [rel .res64]
movdqu xmm1, [rel .res64 + 16]
movdqu xmm2, [rel .res64 + 32]
movdqu xmm3, [rel .res32]
movdqu xmm4, [rel .res32 + 16]
movdqu xmm5, [rel .res32 + 32]
movdqu xmm6, [rel .res16]
movdqu xmm7, [rel .res16 + 16]
movdqu xmm8, [rel .res64_slow]
movdqu xmm9, [rel .res64_slow + 16]

hlt

align 4096
.nan:
dq 0x7ff8000000000000
.big64:
dq 1.0e19
.small64:
dq -1.0e19
.big32:
dq 3.0e9
.edge32:
dq 2147483647.5
.big16:
dq 40000.0
.small16:
dq -40000.0
.edge16:
dq 32767.5

align 16
.res64:
times 6 dq -1
.res32:
times 12 dd -1
.res16:
times 12 dw -1
times 4 dw 0
.res64_slow:
times 4 dq -1
