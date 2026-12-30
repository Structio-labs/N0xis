#!/usr/bin/env python3
"""Writes prelude.h: one fixed file every body compiles against: the types and the operators the engine prints, with their meaning."""
import sys
L = []
A = L.append
A('''#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <immintrin.h>
typedef unsigned __int128 bh_u128;
typedef __int128 bh_i128;
#define __m128 bh_u128
typedef uint64_t (*bh_fn)();
#ifndef BH_STAR
#define BH_STAR uint64_t
#endif
#ifndef BH_UNDEF
#define BH_UNDEF 0
#endif
typedef BH_STAR bh_star_t;
/* a structure no definition is printed of: of some size, and not one byte */
typedef struct { uint8_t b[24]; } bh_struct_t;
extern uint64_t G_BASE, G_RDI, G_RSI, G_RDX, G_RCX, G_R8, G_R9;
extern uint8_t bh_fs[4096];
extern void __stack_chk_fail();
static inline double bh_b2d(uint64_t b){double d;memcpy(&d,&b,8);return d;}
static inline uint64_t bh_d2b(double d){uint64_t b;memcpy(&b,&d,8);return b;}
static inline float bh_b2f(uint32_t b){float d;memcpy(&d,&b,4);return d;}
static inline uint32_t bh_f2b(float d){uint32_t b;memcpy(&b,&d,4);return b;}
''')
A('''
/* The n0xis dialect: floating and vector values are register bit patterns; the operator names are the instruction's. */
#define R128 bh_u128
static inline R128 bh_lo(R128 a,uint64_t lo){return (a>>64<<64)|lo;}
#define SD2(n,e) static inline R128 n(R128 a,R128 b){double x=bh_b2d((uint64_t)a),y=bh_b2d((uint64_t)b);(void)x;(void)y;return bh_lo(a,bh_d2b(e));}
#define SS2(n,e) static inline R128 n(R128 a,R128 b){float x=bh_b2f((uint32_t)a),y=bh_b2f((uint32_t)b);(void)x;(void)y;return (a>>32<<32)|bh_f2b(e);}
SD2(__addsd,x+y) SD2(__subsd,x-y) SD2(__mulsd,x*y) SD2(__divsd,x/y) SD2(__minsd,x<y?x:y) SD2(__maxsd,x>y?x:y)
SS2(__addss,x+y) SS2(__subss,x-y) SS2(__mulss,x*y) SS2(__divss,x/y) SS2(__minss,x<y?x:y) SS2(__maxss,x>y?x:y)
/* What the layer reads as a floating number: its bits, in a register of their own; and one cut to the integer it is stored as. */
static inline R128 bh_sd(uint64_t b){return b;}
static inline R128 bh_ss(uint32_t b){return b;}
#define bh_cut_sd(x) ((uint64_t)(int64_t)bh_b2d((uint64_t)(x)))
#define bh_cut_ss(x) ((uint64_t)(int64_t)bh_b2f((uint32_t)(x)))
/* An argument the text says is an integer, and a call that takes a number: C converts the one to the other. A type of its own says which. */
typedef unsigned long long bh_int_t;
#define bh_int(x) ((bh_int_t)(x))
#define bh_given_sd(x) _Generic((x),bh_int_t:bh_d2b((double)_Generic((x),bh_int_t:(x),default:0)),default:_Generic((x),bh_int_t:0,default:(uint64_t)(x)))
#define bh_given_ss(x) _Generic((x),bh_int_t:bh_f2b((float)_Generic((x),bh_int_t:(x),default:0)),default:_Generic((x),bh_int_t:0,default:(uint32_t)(uint64_t)(x)))
#define bh_dots(x) _Generic((x),R128:bh_b2d(_Generic((x),R128:(uint64_t)(x),default:0)),default:(x))
#define BH_EACH(f,...) __VA_OPT__(BH_1(BH_1(BH_1(BH_ONE(f,__VA_ARGS__)))))
#define BH_1(...) BH_2(BH_2(BH_2(__VA_ARGS__)))
#define BH_2(...) __VA_ARGS__
#define BH_ONE(f,x,...) f(x)__VA_OPT__(,BH_AGAIN BH_PARENS (f,__VA_ARGS__))
#define BH_PARENS ()
#define BH_AGAIN() BH_ONE
/* A number computed of one lane is that number; __movsd and __movss put it under the rest of a register, __movq under nothing. */
static inline R128 __fabssd(R128 a){return bh_d2b(fabs(bh_b2d((uint64_t)a)));}
static inline R128 __fabsss(R128 a){return bh_f2b(fabsf(bh_b2f((uint32_t)a)));}
static inline R128 __negsd(R128 a){return bh_d2b(-bh_b2d((uint64_t)a));}
static inline R128 __negss(R128 a){return bh_f2b(-bh_b2f((uint32_t)a));}
static inline R128 __sqrtsd(R128 a){return bh_d2b(sqrt(bh_b2d((uint64_t)a)));}
static inline R128 __sqrtss(R128 a){return bh_f2b(sqrtf(bh_b2f((uint32_t)a)));}
static inline R128 __movsd(R128 a,R128 b){return bh_lo(a,(uint64_t)b);}
static inline R128 __movss(R128 a,R128 b){return (a>>32<<32)|(uint32_t)b;}
static inline R128 __movq(R128 a){return (uint64_t)a;}
static inline R128 __cvtsi2ss_(int64_t x){return bh_f2b((float)x);}
#define __cvtsi2ss(x) __cvtsi2ss_((int64_t)(x))
#define __vcvtsi2ss(x) __cvtsi2ss(x)
#define __unpcklpd(a,b) __punpcklqdq(a,b)
#define __unpckhpd(a,b) __punpckhqdq(a,b)
/* Half a register: to memory, one operand, the half it stores; into a register, two. */
#define BH_1OR2(_1,_2,n,...) n
#define __movlpd(...) BH_1OR2(__VA_ARGS__,bh_movl2,bh_movl1)(__VA_ARGS__)
#define __movlps(...) __movlpd(__VA_ARGS__)
#define __movhpd(...) BH_1OR2(__VA_ARGS__,bh_movh2,bh_movh1)(__VA_ARGS__)
#define __movhps(...) __movhpd(__VA_ARGS__)
#define __movlhps(a,b) bh_movh2(a,b)
static inline R128 bh_movl1(R128 a){return (uint64_t)a;}
static inline R128 bh_movh1(R128 a){return a>>64;}
static inline R128 bh_movl2(R128 a,R128 b){return bh_lo(a,(uint64_t)b);}
static inline R128 bh_movh2(R128 a,R128 b){return (b<<64)|(uint64_t)a;}
static inline R128 __movhlps(R128 a,R128 b){return bh_lo(a,(uint64_t)(b>>64));}
static inline R128 __cvtsi2sd_(int64_t x){return bh_d2b((double)x);}
#define __cvtsi2sd(x) __cvtsi2sd_((int64_t)(x))
#define __vcvtsi2sd(x) __cvtsi2sd(x)
static inline int64_t __cvttsd2si(R128 a){return _mm_cvttsd_si64(_mm_castsi128_pd(_mm_set_epi64x(0,(int64_t)(uint64_t)a)));}
static inline uint32_t __cvttsd2si32(R128 a){return (uint32_t)_mm_cvttsd_si32(_mm_castsi128_pd(_mm_set_epi64x(0,(int64_t)(uint64_t)a)));}
static inline int64_t __cvttss2si(R128 a){return _mm_cvttss_si64(_mm_castsi128_ps(_mm_set_epi64x(0,(int64_t)(uint32_t)a)));}
static inline uint32_t __cvttss2si32(R128 a){return (uint32_t)_mm_cvttss_si32(_mm_castsi128_ps(_mm_set_epi64x(0,(int64_t)(uint32_t)a)));}
static inline R128 __cvtsd2ss(R128 a){return bh_f2b((float)bh_b2d((uint64_t)a));}
static inline R128 __cvtss2sd(R128 a){return bh_d2b((double)bh_b2f((uint32_t)a));}
#define FC(n,e) static inline int n##_sd(R128 a,R128 b){double x=bh_b2d((uint64_t)a),y=bh_b2d((uint64_t)b);return e;} static inline int n##_ss(R128 a,R128 b){float x=bh_b2f((uint32_t)a),y=bh_b2f((uint32_t)b);return e;}
FC(__fcmp_uge,!(x<y)) FC(__fcmp_ugt,!(x<=y)) FC(__fcmp_ule,!(x>y)) FC(__fcmp_ult,!(x>=y)) FC(__fcmp_uno,x!=x||y!=y) FC(__fcmp_ord,x==x&&y==y) FC(__fcmp_oeq,x==y) FC(__fcmp_une,!(x==y)) FC(__fcmp_olt,x<y) FC(__fcmp_ole,x<=y) FC(__fcmp_ogt,x>y) FC(__fcmp_oge,x>=y) FC(__fcmp_one,x<y||x>y) FC(__fcmp_ueq,!(x<y||x>y))
#define __double_bits(x) ((uint64_t)(x))
#define __float_bits(x) ((uint32_t)(x))
#define __seg_fs(o) ((uint64_t)bh_fs+(uint64_t)(o))
static inline uint64_t __max(int64_t a,int64_t b){return a>b?a:b;} static inline uint64_t __min(int64_t a,int64_t b){return a<b?a:b;}
static inline uint64_t __umax(uint64_t a,uint64_t b){return a>b?a:b;} static inline uint64_t __umin(uint64_t a,uint64_t b){return a<b?a:b;}
static inline uint64_t __cqo(int64_t x){return x<0?~0ull:0;}
// The one-operand multiply's high half and divide's halves at the width the lift states: 8, 16, 32 or 64.
static inline uint64_t bh_wmask(int w){return w>=64?~0ull:(1ull<<w)-1;}
static inline int64_t bh_sext(uint64_t v,int w){return w>=64?(int64_t)v:(int64_t)(v<<(64-w))>>(64-w);}
static inline uint64_t __umulh(uint64_t a,uint64_t b,int w){return w>=64?(uint64_t)(((bh_u128)a*b)>>64):((a&bh_wmask(w))*(b&bh_wmask(w)))>>w;}
static inline uint64_t __mulh(uint64_t a,uint64_t b,int w){return w>=64?(uint64_t)(((bh_i128)(int64_t)a*(int64_t)b)>>64):(uint64_t)((bh_sext(a,w)*bh_sext(b,w))>>w)&bh_wmask(w);}
static inline uint64_t __cdq(uint64_t x){return (uint32_t)((int32_t)x>>31);}
#define BH_DIVIDEND(w,hi,lo) ((w)>=64?(((bh_u128)(hi)<<64)|(lo)):(bh_u128)((((uint64_t)(hi)&bh_wmask(w))<<(w))|((uint64_t)(lo)&bh_wmask(w))))
#define BH_SDIVIDEND(w,hi,lo) ((w)>=64?(bh_i128)(((bh_u128)(hi)<<64)|(lo)):(bh_i128)bh_sext((((uint64_t)(hi)&bh_wmask(w))<<(w))|((uint64_t)(lo)&bh_wmask(w)),2*(w)))
#define BH_DIVISOR(w,d) ((bh_u128)((uint64_t)(d)&bh_wmask(w)))
#define BH_SDIVISOR(w,d) ((bh_i128)bh_sext((uint64_t)(d),(w)))
static inline uint64_t __udiv(uint64_t hi,uint64_t lo,uint64_t d,int w){return (uint64_t)(BH_DIVIDEND(w,hi,lo)/BH_DIVISOR(w,d));}
static inline uint64_t __urem(uint64_t hi,uint64_t lo,uint64_t d,int w){return (uint64_t)(BH_DIVIDEND(w,hi,lo)%BH_DIVISOR(w,d));}
static inline uint64_t __idiv(uint64_t hi,uint64_t lo,uint64_t d,int w){return (uint64_t)(BH_SDIVIDEND(w,hi,lo)/BH_SDIVISOR(w,d));}
static inline uint64_t __irem(uint64_t hi,uint64_t lo,uint64_t d,int w){return (uint64_t)(BH_SDIVIDEND(w,hi,lo)%BH_SDIVISOR(w,d));}
// The operand's C type is its width, since the lift reads a narrow register through a cast. `bsr` leaves its destination on zero; 0 here.
static inline uint64_t bh_rot(uint64_t x,unsigned n,unsigned w,int left){uint64_t m=w==64?~0ull:(1ull<<w)-1;x&=m;n&=(w>32?63:31);n%=w;if(!n)return x;return ((left?(x<<n)|(x>>(w-n)):(x>>n)|(x<<(w-n))))&m;}
#define __rol(x,n) bh_rot((uint64_t)(x),(unsigned)(n),8*sizeof(x),1)
#define __ror(x,n) bh_rot((uint64_t)(x),(unsigned)(n),8*sizeof(x),0)
#define __bswap(x) (sizeof(x)==4?(uint64_t)__builtin_bswap32((uint32_t)(x)):sizeof(x)==2?(uint64_t)__builtin_bswap16((uint16_t)(x)):(uint64_t)__builtin_bswap64((uint64_t)(x)))
static inline uint64_t bh_bsr(uint64_t x){return x?63-__builtin_clzll(x):0;}
static inline uint64_t bh_bsf(uint64_t x){return x?__builtin_ctzll(x):0;}
#define BH_MASKED(x) (sizeof(x)==8?(uint64_t)(x):(uint64_t)(x)&((1ull<<(8*sizeof(x)))-1))
#define __bsr(x) bh_bsr(BH_MASKED(x))
#define __bsf(x) bh_bsf(BH_MASKED(x))
#define __tzcnt(x) (BH_MASKED(x)?(uint64_t)__builtin_ctzll(BH_MASKED(x)):(uint64_t)(8*sizeof(x)))
#define __lzcnt(x) (BH_MASKED(x)?(uint64_t)(__builtin_clzll(BH_MASKED(x))-(64-8*sizeof(x))):(uint64_t)(8*sizeof(x)))
#define __popcnt(x) ((uint64_t)__builtin_popcountll(BH_MASKED(x)))
static inline __m128i bh_x(R128 a){__m128i r;memcpy(&r,&a,16);return r;}
static inline R128 bh_r(__m128i a){R128 r;memcpy(&r,&a,16);return r;}
static inline __m128d bh_xd(R128 a){__m128d r;memcpy(&r,&a,16);return r;}
static inline R128 bh_rd(__m128d a){R128 r;memcpy(&r,&a,16);return r;}
#define V2(n,e) static inline R128 n(R128 a,R128 b){return bh_r(e(bh_x(a),bh_x(b)));}
V2(__paddb,_mm_add_epi8) V2(__paddw,_mm_add_epi16) V2(__paddd,_mm_add_epi32) V2(__paddq,_mm_add_epi64) V2(__psubb,_mm_sub_epi8) V2(__psubw,_mm_sub_epi16) V2(__psubd,_mm_sub_epi32) V2(__psubq,_mm_sub_epi64)
V2(__pcmpeqb,_mm_cmpeq_epi8) V2(__pcmpeqw,_mm_cmpeq_epi16) V2(__pcmpeqd,_mm_cmpeq_epi32) V2(__pcmpgtb,_mm_cmpgt_epi8) V2(__pcmpgtw,_mm_cmpgt_epi16) V2(__pcmpgtd,_mm_cmpgt_epi32)
V2(__punpcklbw,_mm_unpacklo_epi8) V2(__punpcklwd,_mm_unpacklo_epi16) V2(__punpckldq,_mm_unpacklo_epi32) V2(__punpcklqdq,_mm_unpacklo_epi64) V2(__punpckhbw,_mm_unpackhi_epi8) V2(__punpckhwd,_mm_unpackhi_epi16) V2(__punpckhdq,_mm_unpackhi_epi32) V2(__punpckhqdq,_mm_unpackhi_epi64)
V2(__pand,_mm_and_si128) V2(__por,_mm_or_si128) V2(__pxor,_mm_xor_si128) V2(__pandn,_mm_andnot_si128)
static inline uint64_t __pmovmskb(R128 a){return (uint32_t)_mm_movemask_epi8(bh_x(a));}
typedef __typeof__(_mm_setzero_ps()) bh_f4; /* `__m128` is a name of the text here */
static inline bh_f4 bh_xs(R128 a){bh_f4 r;memcpy(&r,&a,16);return r;}
static inline R128 bh_rs(bh_f4 a){R128 r;memcpy(&r,&a,16);return r;}
static inline uint64_t __movmskps(R128 a){return (uint32_t)_mm_movemask_ps(bh_xs(a));} static inline uint64_t __movmskpd(R128 a){return (uint32_t)_mm_movemask_pd(bh_xd(a));}
static inline R128 __unpcklps(R128 a,R128 b){return bh_rs(_mm_unpacklo_ps(bh_xs(a),bh_xs(b)));} static inline R128 __unpckhps(R128 a,R128 b){return bh_rs(_mm_unpackhi_ps(bh_xs(a),bh_xs(b)));}
static inline R128 __cvtdq2ps(R128 a){return bh_rs(_mm_cvtepi32_ps(bh_x(a)));} static inline R128 __cvtdq2pd(R128 a){return bh_rd(_mm_cvtepi32_pd(bh_x(a)));}
static inline R128 __cvttps2dq(R128 a){return bh_r(_mm_cvttps_epi32(bh_xs(a)));} static inline R128 __cvttpd2dq(R128 a){return bh_r(_mm_cvttpd_epi32(bh_xd(a)));}
static inline R128 __cvtps2pd(R128 a){return bh_rd(_mm_cvtps_pd(bh_xs(a)));} static inline R128 __cvtpd2ps(R128 a){return bh_rs(_mm_cvtpd_ps(bh_xd(a)));}
#define VS(n,e) static inline R128 n(R128 a,uint64_t c){__m128i x=bh_x(a);__m128i co=_mm_cvtsi64_si128((long long)c);return bh_r(e(x,co));}
VS(__pslld,_mm_sll_epi32) VS(__psrld,_mm_srl_epi32) VS(__psrad,_mm_sra_epi32) VS(__psllq,_mm_sll_epi64) VS(__psrlq,_mm_srl_epi64) VS(__psllw,_mm_sll_epi16) VS(__psrlw,_mm_srl_epi16) VS(__psraw,_mm_sra_epi16)
static inline R128 __psrldq(R128 a,int c){return c>15?0:a>>(8*c);} static inline R128 __pslldq(R128 a,int c){return c>15?0:a<<(8*c);}
static inline R128 __pshufd(R128 a,int imm){uint32_t s[4],o[4];memcpy(s,&a,16);for(int i=0;i<4;i++)o[i]=s[(imm>>(2*i))&3];R128 r;memcpy(&r,o,16);return r;}
#define PD2(n,op) static inline R128 n(R128 a,R128 b){double x[2],y[2];memcpy(x,&a,16);memcpy(y,&b,16);x[0]=x[0] op y[0];x[1]=x[1] op y[1];R128 r;memcpy(&r,x,16);return r;}
#define PS2(n,op) static inline R128 n(R128 a,R128 b){float x[4],y[4];memcpy(x,&a,16);memcpy(y,&b,16);for(int i=0;i<4;i++)x[i]=x[i] op y[i];R128 r;memcpy(&r,x,16);return r;}
PD2(__addpd,+) PD2(__subpd,-) PD2(__mulpd,*) PD2(__divpd,/) PS2(__addps,+) PS2(__subps,-) PS2(__mulps,*) PS2(__divps,/)
#define PDM(n,e) static inline R128 n(R128 a,R128 b){double x[2],y[2];memcpy(x,&a,16);memcpy(y,&b,16);uint64_t o[2];for(int i=0;i<2;i++){double p=x[i],q=y[i];o[i]=(e)?~0ull:0;}R128 r;memcpy(&r,o,16);return r;}
PDM(__fcmpmask_olt_pd,p<q) PDM(__fcmpmask_oeq_pd,p==q) PDM(__fcmpmask_ole_pd,p<=q) PDM(__fcmpmask_une_pd,!(p==q))
#define FM(r) static inline R128 __fcmpmask_##r##_sd(R128 a,R128 b){return bh_lo(a,__fcmp_##r##_sd(a,b)?~0ull:0);} static inline R128 __fcmpmask_##r##_ss(R128 a,R128 b){return (a>>32<<32)|(__fcmp_##r##_ss(a,b)?~0u:0);}
FM(olt) FM(ole) FM(oeq) FM(une) FM(uno) FM(ord) FM(ult) FM(ule) FM(oge) FM(ogt) FM(uge) FM(ugt)
''')
# What an atomic instruction leaves in memory, of what it held and what the instruction brings: one thread runs a body here.
A('''
#define __atomic_inc(o) ((o)+1)
#define __atomic_dec(o) ((o)-1)
#define __atomic_add(o,v) ((o)+(v))
#define __atomic_sub(o,v) ((o)-(v))
#define __atomic_and(o,v) ((o)&(v))
#define __atomic_or(o,v) ((o)|(v))
#define __atomic_xor(o,v) ((o)^(v))
#define __atomic_xadd(o,v) ((o)+(v))
#define __atomic_xchg(o,v) ((void)(o),(v))
#define __atomic_cmpxchg(o,e,v) ((o)==(e)?(v):(o))
#define alloca(n) ((uint64_t)__builtin_alloca(n))
''')
# Element after element upwards, as the processor does it: a copy a little above its source repeats what it has just written.
for letter, bits in ("b", 8), ("w", 16), ("d", 32), ("q", 64):
    A(f'''
static inline void bh_rep_movs{letter}(uint64_t to, uint64_t from, uint64_t n){{ for (; n; n--, to += {bits // 8}, from += {bits // 8}) *(volatile uint{bits}_t *)to = *(volatile uint{bits}_t *)from; }}
static inline void bh_rep_stos{letter}(uint64_t to, uint64_t v, uint64_t n){{ for (; n; n--, to += {bits // 8}) *(volatile uint{bits}_t *)to = (uint{bits}_t)v; }}
#define __rep_movs{letter}(to,from,n) bh_rep_movs{letter}((uint64_t)(to),(uint64_t)(from),(uint64_t)(n))
#define __rep_stos{letter}(to,v,n) bh_rep_stos{letter}((uint64_t)(to),(uint64_t)(v),(uint64_t)(n))
''')
# Hints. What one is given is worked out and dropped.
A("".join(f"#define {hint}(p) ((void)(p))\n" for hint in ("__prefetcht0", "__prefetcht1", "__prefetcht2", "__prefetchnta", "__prefetchw")) + "#define __pause() ((void)0)\n")
# The rest of the packed operations, each by the compiler's own name for the instruction, or lane by lane where that wants a
# constant selector. SSSE3 to SSE4.2 ones carry their target with them, so a body needs no flag.
A('''
#define BH_PS __typeof__(_mm_setzero_ps())
#define BH_T(t) static inline __attribute__((target(t)))
#define T2(t,n,e) BH_T(t) R128 n(R128 a,R128 b){return bh_r(e(bh_x(a),bh_x(b)));}
#define T1(t,n,e) BH_T(t) R128 n(R128 a){return bh_r(e(bh_x(a)));}
#define F1(n,e) static inline R128 n(R128 a){BH_PS x;memcpy(&x,&a,16);x=e(x);R128 r;memcpy(&r,&x,16);return r;}
#define F2(n,e) static inline R128 n(R128 a,R128 b){BH_PS x,y;memcpy(&x,&a,16);memcpy(&y,&b,16);x=e(x,y);R128 r;memcpy(&r,&x,16);return r;}
#define D2(n,e) static inline R128 n(R128 a,R128 b){return bh_rd(e(bh_xd(a),bh_xd(b)));}
V2(__paddsb,_mm_adds_epi8) V2(__paddsw,_mm_adds_epi16) V2(__paddusb,_mm_adds_epu8) V2(__paddusw,_mm_adds_epu16) V2(__psubsb,_mm_subs_epi8) V2(__psubsw,_mm_subs_epi16) V2(__psubusb,_mm_subs_epu8) V2(__psubusw,_mm_subs_epu16)
V2(__pmullw,_mm_mullo_epi16) V2(__pmulhw,_mm_mulhi_epi16) V2(__pmulhuw,_mm_mulhi_epu16) V2(__pmuludq,_mm_mul_epu32) V2(__pmaddwd,_mm_madd_epi16) V2(__psadbw,_mm_sad_epu8) V2(__pavgb,_mm_avg_epu8) V2(__pavgw,_mm_avg_epu16)
V2(__pminsw,_mm_min_epi16) V2(__pmaxsw,_mm_max_epi16) V2(__pminub,_mm_min_epu8) V2(__pmaxub,_mm_max_epu8) V2(__packsswb,_mm_packs_epi16) V2(__packssdw,_mm_packs_epi32) V2(__packuswb,_mm_packus_epi16)
T2("sse4.1",__pmulld,_mm_mullo_epi32) T2("sse4.1",__pmuldq,_mm_mul_epi32) T2("sse4.1",__packusdw,_mm_packus_epi32) T2("sse4.1",__pcmpeqq,_mm_cmpeq_epi64) T2("sse4.2",__pcmpgtq,_mm_cmpgt_epi64) T2("ssse3",__pshufb,_mm_shuffle_epi8)
T2("sse4.1",__pminsb,_mm_min_epi8) T2("sse4.1",__pmaxsb,_mm_max_epi8) T2("sse4.1",__pminuw,_mm_min_epu16) T2("sse4.1",__pmaxuw,_mm_max_epu16) T2("sse4.1",__pminsd,_mm_min_epi32) T2("sse4.1",__pmaxsd,_mm_max_epi32) T2("sse4.1",__pminud,_mm_min_epu32) T2("sse4.1",__pmaxud,_mm_max_epu32)
T1("ssse3",__pabsb,_mm_abs_epi8) T1("ssse3",__pabsw,_mm_abs_epi16) T1("ssse3",__pabsd,_mm_abs_epi32)
T1("sse4.1",__pmovzxbw,_mm_cvtepu8_epi16) T1("sse4.1",__pmovzxbd,_mm_cvtepu8_epi32) T1("sse4.1",__pmovzxbq,_mm_cvtepu8_epi64) T1("sse4.1",__pmovzxwd,_mm_cvtepu16_epi32) T1("sse4.1",__pmovzxwq,_mm_cvtepu16_epi64) T1("sse4.1",__pmovzxdq,_mm_cvtepu32_epi64)
T1("sse4.1",__pmovsxbw,_mm_cvtepi8_epi16) T1("sse4.1",__pmovsxbd,_mm_cvtepi8_epi32) T1("sse4.1",__pmovsxbq,_mm_cvtepi8_epi64) T1("sse4.1",__pmovsxwd,_mm_cvtepi16_epi32) T1("sse4.1",__pmovsxwq,_mm_cvtepi16_epi64) T1("sse4.1",__pmovsxdq,_mm_cvtepi32_epi64)
F1(__sqrtps,_mm_sqrt_ps) F1(__rsqrtps,_mm_rsqrt_ps) F1(__rcpps,_mm_rcp_ps) F2(__minps,_mm_min_ps) F2(__maxps,_mm_max_ps) D2(__minpd,_mm_min_pd) D2(__maxpd,_mm_max_pd)
static inline R128 __sqrtpd(R128 a){return bh_rd(_mm_sqrt_pd(bh_xd(a)));}
#define BH_W(a) uint16_t w[8],q[8];memcpy(w,&a,16);memcpy(q,w,16)
static inline R128 __pshuflw(R128 a,int c){BH_W(a);for(int i=0;i<4;i++)q[i]=w[(c>>(2*i))&3];R128 r;memcpy(&r,q,16);return r;}
static inline R128 __pshufhw(R128 a,int c){BH_W(a);for(int i=0;i<4;i++)q[4+i]=w[4+((c>>(2*i))&3)];R128 r;memcpy(&r,q,16);return r;}
static inline R128 __shufps(R128 a,R128 b,int c){uint32_t x[4],y[4],o[4];memcpy(x,&a,16);memcpy(y,&b,16);o[0]=x[c&3];o[1]=x[(c>>2)&3];o[2]=y[(c>>4)&3];o[3]=y[(c>>6)&3];R128 r;memcpy(&r,o,16);return r;}
static inline R128 __shufpd(R128 a,R128 b,int c){uint64_t x[2],y[2],o[2];memcpy(x,&a,16);memcpy(y,&b,16);o[0]=x[c&1];o[1]=y[(c>>1)&1];R128 r;memcpy(&r,o,16);return r;}
static inline R128 __palignr(R128 a,R128 b,int c){uint8_t x[48]={0};memcpy(x,&b,16);memcpy(x+16,&a,16);R128 r;memcpy(&r,x+(c>32?32:c),16);return r;}
#define BH_IN(n,t) static inline R128 n(R128 a,uint64_t v,int i){t x[16/sizeof(t)];memcpy(x,&a,16);x[i&(16/sizeof(t)-1)]=(t)v;R128 r;memcpy(&r,x,16);return r;}
#define BH_OUT(n,t) static inline uint64_t n(R128 a,int i){t x[16/sizeof(t)];memcpy(x,&a,16);return x[i&(16/sizeof(t)-1)];}
BH_IN(__pinsrb,uint8_t) BH_IN(__pinsrw,uint16_t) BH_IN(__pinsrd,uint32_t) BH_IN(__pinsrq,uint64_t) BH_OUT(__pextrb,uint8_t) BH_OUT(__pextrw,uint16_t) BH_OUT(__pextrd,uint32_t) BH_OUT(__pextrq,uint64_t)
#define BH_BLEND(n,t) static inline R128 n(R128 a,R128 b,int c){t x[16/sizeof(t)],y[16/sizeof(t)];memcpy(x,&a,16);memcpy(y,&b,16);for(unsigned i=0;i<16/sizeof(t);i++)if(c>>i&1)x[i]=y[i];R128 r;memcpy(&r,x,16);return r;}
BH_BLEND(__pblendw,uint16_t) BH_BLEND(__blendps,uint32_t) BH_BLEND(__blendpd,uint64_t)
''')
open(sys.argv[1], "w").write("\n".join(l for l in L if l) + "\n")
