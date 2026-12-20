?ExternalQueryInterface@CObjectContrib@@QAEHPBU_GUID@@PAPAX@Z PROC ; CObjectContrib::ExternalQueryInterface, COMDAT
; _this$ = ecx

; 77   : {

  00000	55		 push	 ebp
  00001	8b ec		 mov	 ebp, esp

; 78   :     QUERY_INTERFACES(_CObjectContrib_interfaceEntries, contribution);

  00003	a1 00 00 00 00	 mov	 eax, DWORD PTR ?_CObjectContrib_interfaceEntries@@3QBUtagINTERFACEENTRY@@B
  00008	56		 push	 esi
  00009	57		 push	 edi
  0000a	8b f1		 mov	 esi, ecx
  0000c	33 ff		 xor	 edi, edi
$LN12@ExternalQu:
  0000e	85 c0		 test	 eax, eax
  00010	0f 84 ea ff ff
	ff		 je	 $LN3@ExternalQu
  00016	6a 10		 push	 16			; 00000010H
  00018	50		 push	 eax
  00019	ff 75 08	 push	 DWORD PTR _iid$[ebp]
  0001c	e8 00 00 00 00	 call	 _memcmp
  00021	83 c4 0c	 add	 esp, 12			; 0000000cH
  00024	85 c0		 test	 eax, eax
  00026	75 21		 jne	 SHORT $LN14@ExternalQu
  00028	8b 0c fd 04 00
	00 00		 mov	 ecx, DWORD PTR ?_CObjectContrib_interfaceEntries@@3QBUtagINTERFACEENTRY@@B[edi*8+4]
  0002f	8b 45 0c	 mov	 eax, DWORD PTR _out$[ebp]
  00032	03 ce		 add	 ecx, esi
$LN13@ExternalQu:
  00034	89 08		 mov	 DWORD PTR [eax], ecx
  00036	8d 46 04	 lea	 eax, DWORD PTR [esi+4]
  00039	50		 push	 eax
  0003a	ff 15 00 00 00
	00		 call	 DWORD PTR __imp__InterlockedIncrement@4
  00040	33 c0		 xor	 eax, eax
  00042	40		 inc	 eax
$LN6@ExternalQu:
  00043	5f		 pop	 edi
  00044	5e		 pop	 esi

; 79   : }

  00045	5d		 pop	 ebp
  00046	c2 08 00	 ret	 8
$LN14@ExternalQu:

; 78   :     QUERY_INTERFACES(_CObjectContrib_interfaceEntries, contribution);

  00049	8b 04 fd 08 00
	00 00		 mov	 eax, DWORD PTR ?_CObjectContrib_interfaceEntries@@3QBUtagINTERFACEENTRY@@B[edi*8+8]
  00050	47		 inc	 edi
  00051	eb bb		 jmp	 SHORT $LN12@ExternalQu

; Scenario dead code below
$LN3@ExternalQu:
  00000	6a 10		 push	 16			; 00000010H
  00002	68 00 00 00 00	 push	 OFFSET _IID_IUnknown
  00007	ff 75 08	 push	 DWORD PTR _iid$[ebp]
  0000a	e8 00 00 00 00	 call	 _memcmp
  0000f	83 c4 0c	 add	 esp, 12			; 0000000cH
  00012	85 c0		 test	 eax, eax
  00014	8b 45 0c	 mov	 eax, DWORD PTR _out$[ebp]
  00017	75 08		 jne	 SHORT $LN1@ExternalQu
  00019	8d 4e 08	 lea	 ecx, DWORD PTR [esi+8]
  0001c	e9 13 00 00 00	 jmp	 $LN13@ExternalQu
$LN1@ExternalQu:
  00021	83 20 00	 and	 DWORD PTR [eax], 0
  00024	33 c0		 xor	 eax, eax
  00026	e9 18 00 00 00	 jmp	 $LN6@ExternalQu
?ExternalQueryInterface@CObjectContrib@@QAEHPBU_GUID@@PAPAX@Z ENDP ; CObjectContrib::ExternalQueryInterface
