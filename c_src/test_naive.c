#include <stdio.h>
#include "dlpl_params.h"
#include "dlpl_ntt.h"
#include "dlpl_poly.h"

int main() {
    printf("Testing naive polynomial multiplication\n");
    printf("n=%d, k=%d, q=%d\n", DLPL_N, DLPL_K, DLPL_Q);
    printf("NTT_SUPPORT=%d\n", DLPL_NTT_SUPPORT);
    
    ntt_init();
    
    /* Create simple polynomials for testing */
    poly_t a, b, c;
    poly_zero(&a);
    poly_zero(&b);
    
    /* a = 1 + x */
    a.coeffs[0] = 1;
    a.coeffs[1] = 1;
    
    /* b = 1 - x */
    b.coeffs[0] = 1;
    b.coeffs[1] = DLPL_Q - 1;  /* -1 mod q */
    
    /* Expected: (1+x)(1-x) = 1 - x^2 */
    /* In Z[x]/(x^n+1): same as 1 - x^2 for small degrees */
    
    poly_mul_ntt(&c, &a, &b);
    
    printf("(1+x)*(1-x) = ");
    int printed = 0;
    for (int i = 0; i < DLPL_N; i++) {
        if (c.coeffs[i] != 0 && i < 10) {
            int16_t val = c.coeffs[i];
            if (val > DLPL_Q/2) val -= DLPL_Q;
            printf("%+d*x^%d ", val, i);
            printed++;
        }
    }
    if (printed == 0) printf("0");
    printf("\n");
    
    /* Expected: 1 - x^2, so c[0]=1, c[2]=q-1 */
    if (c.coeffs[0] == 1 && c.coeffs[1] == 0 && c.coeffs[2] == DLPL_Q - 1) {
        printf("Result is correct: 1 - x^2\n");
        return 0;
    } else {
        printf("Result is WRONG!\n");
        printf("c[0]=%d, c[1]=%d, c[2]=%d\n", c.coeffs[0], c.coeffs[1], c.coeffs[2]);
        return 1;
    }
}
