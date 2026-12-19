#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <x86intrin.h>
typedef struct { uint64_t l[5][8]; } __attribute__((aligned(64))) fe8;
void fe_mul(fe8 *o, const fe8 *a, const fe8 *b);
void fe_sqr(fe8 *o, const fe8 *a);
int main(int argc, char **argv){
  if (argc > 1) {
    fe8 a, b, o, q; int n;
    while (scanf("%d", &n) == 1) {
      for (int i=0;i<5;i++) for (int j=0;j<8;j++) scanf("%lx", &a.l[i][j]);
      for (int i=0;i<5;i++) for (int j=0;j<8;j++) scanf("%lx", &b.l[i][j]);
      fe_mul(&o, &a, &b); fe_sqr(&q, &a);
      for (int i=0;i<5;i++) for (int j=0;j<8;j++) printf("%lx ", o.l[i][j]);
      for (int i=0;i<5;i++) for (int j=0;j<8;j++) printf("%lx ", q.l[i][j]);
      printf("\n");
    }
    return 0;
  }
  static fe8 x[16]; for (int k=0;k<16;k++) for (int i=0;i<5;i++) for(int j=0;j<8;j++) x[k].l[i][j]=(0x123456789abULL*(k+1)*(i+3)*(j+7)) & ((1ULL<<48)-1);
  uint64_t N=20000000, t0=__rdtsc();
  for (uint64_t r=0;r<N;r++) fe_mul(&x[0], &x[0], &x[1]);
  uint64_t t1=__rdtsc();
  for (uint64_t r=0;r<N/4;r++) { fe_mul(&x[2],&x[2],&x[1]); fe_mul(&x[3],&x[3],&x[1]); fe_mul(&x[4],&x[4],&x[1]); fe_mul(&x[5],&x[5],&x[1]); }
  uint64_t t2=__rdtsc();
  for (uint64_t r=0;r<N;r++) fe_sqr(&x[6], &x[6]);
  uint64_t t3=__rdtsc();
  double c=0.731;
  printf("mul latency %.1f cyc/call (%.2f per lane)\nmul 4-way   %.1f cyc/call (%.2f per lane)\nsqr latency %.1f cyc/call\n",
    (t1-t0)/(double)N/c, (t1-t0)/(double)N/c/8, (t2-t1)/(double)N/c, (t2-t1)/(double)N/c/8, (t3-t2)/(double)N/c);
  return (int)x[0].l[0][0]&1;
}
