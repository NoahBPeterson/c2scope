?BtIsSunflower@btopt@@AAEH_K0@Z PROC			; btopt::BtIsSunflower, COMDAT
; _this$ = ecx

; 9    : {

  00000	55		 push	 ebp
  00001	8b ec		 mov	 ebp, esp
  00003	56		 push	 esi

; 10   :     return BtIsSunflowerOffsetAtFirstArg(a, b) || BtIsSunflowerOffsetAtFirstArg(b, a);

  00004	ff 75 14	 push	 DWORD PTR _b$[ebp+4]
  00007	8b f1		 mov	 esi, ecx
  00009	ff 75 10	 push	 DWORD PTR _b$[ebp]
  0000c	ff 75 0c	 push	 DWORD PTR _a$[ebp+4]
  0000f	ff 75 08	 push	 DWORD PTR _a$[ebp]
  00012	e8 00 00 00 00	 call	 ?BtIsSunflowerOffsetAtFirstArg@btopt@@AAEH_K0@Z ; btopt::BtIsSunflowerOffsetAtFirstArg
  00017	85 c0		 test	 eax, eax
  00019	75 1c		 jne	 SHORT $LN3@BtIsSunflo
  0001b	ff 75 0c	 push	 DWORD PTR _a$[ebp+4]
  0001e	8b ce		 mov	 ecx, esi
  00020	ff 75 08	 push	 DWORD PTR _a$[ebp]
  00023	ff 75 14	 push	 DWORD PTR _b$[ebp+4]
  00026	ff 75 10	 push	 DWORD PTR _b$[ebp]
  00029	e8 00 00 00 00	 call	 ?BtIsSunflowerOffsetAtFirstArg@btopt@@AAEH_K0@Z ; btopt::BtIsSunflowerOffsetAtFirstArg
  0002e	85 c0		 test	 eax, eax
  00030	75 05		 jne	 SHORT $LN3@BtIsSunflo
$LN4@BtIsSunflo:
  00032	5e		 pop	 esi

; 11   : }

  00033	5d		 pop	 ebp
  00034	c2 10 00	 ret	 16			; 00000010H
$LN3@BtIsSunflo:

; 10   :     return BtIsSunflowerOffsetAtFirstArg(a, b) || BtIsSunflowerOffsetAtFirstArg(b, a);

  00037	33 c0		 xor	 eax, eax
  00039	40		 inc	 eax
  0003a	eb f6		 jmp	 SHORT $LN4@BtIsSunflo
?BtIsSunflower@btopt@@AAEH_K0@Z ENDP			; btopt::BtIsSunflower
