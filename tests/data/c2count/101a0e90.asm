?IsPointerToPointerToVoid@TypeSystem@@YIHPAUtagRICHTYPE@@@Z PROC ; TypeSystem::IsPointerToPointerToVoid, COMDAT
; _type$ = ecx

; 15   :     if (type->kind == 7) {

  00000	80 79 04 07	 cmp	 BYTE PTR [ecx+4], 7
  00004	75 16		 jne	 SHORT $LN1@IsPointerT

; 16   :         type = type->pointee;

  00006	8b 49 10	 mov	 ecx, DWORD PTR [ecx+16]

; 17   :         if (type) {

  00009	85 c9		 test	 ecx, ecx
  0000b	74 0f		 je	 SHORT $LN1@IsPointerT
$LN11@IsPointerT:

; 18   :             while (type->kind == 5)

  0000d	80 79 04 05	 cmp	 BYTE PTR [ecx+4], 5
  00011	74 0c		 je	 SHORT $LL3@IsPointerT

; 20   :             if (IsPointerToVoid(type))

  00013	e8 00 00 00 00	 call	 ?IsPointerToVoid@TypeSystem@@YIHPAUtagRICHTYPE@@@Z ; TypeSystem::IsPointerToVoid
  00018	85 c0		 test	 eax, eax
  0001a	75 08		 jne	 SHORT $LN12@IsPointerT
$LN1@IsPointerT:

; 22   :         }
; 23   :     }
; 24   :     return 0;

  0001c	33 c0		 xor	 eax, eax

; 25   : }

  0001e	c3		 ret	 0
$LL3@IsPointerT:

; 19   :                 type = type->modified;

  0001f	8b 49 14	 mov	 ecx, DWORD PTR [ecx+20]
  00022	eb e9		 jmp	 SHORT $LN11@IsPointerT
$LN12@IsPointerT:

; 21   :                 return 1;

  00024	33 c0		 xor	 eax, eax
  00026	40		 inc	 eax

; 25   : }

  00027	c3		 ret	 0
?IsPointerToPointerToVoid@TypeSystem@@YIHPAUtagRICHTYPE@@@Z ENDP ; TypeSystem::IsPointerToPointerToVoid
