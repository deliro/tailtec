    .section .rwtext, "ax"
    .align 4
    .global tailtec_chacha20_permute
    .hidden tailtec_chacha20_permute
    .type tailtec_chacha20_permute, @function

    /* a4..a15 keep state words 4..15.
     * a2 keeps word 0. a3 loads one of words 1..3 from the stack.
     * The addition and XOR of the four quarters share one SAR setting.
     * SRC concatenates its two source words, so identical sources rotate.
     */
    .macro add_xor_a b0, b1, b2, b3, d0, d1, d2, d3
        add.n a2, a2, \b0
        xor \d0, \d0, a2
        l32i.n a3, a1, 4
        add.n a3, a3, \b1
        xor \d1, \d1, a3
        s32i.n a3, a1, 4
        l32i.n a3, a1, 8
        add.n a3, a3, \b2
        xor \d2, \d2, a3
        s32i.n a3, a1, 8
        l32i.n a3, a1, 12
        add.n a3, a3, \b3
        xor \d3, \d3, a3
        s32i.n a3, a1, 12
    .endm

    .macro rotate4 r0, r1, r2, r3, amount
        ssai \amount
        src \r0, \r0, \r0
        src \r1, \r1, \r1
        src \r2, \r2, \r2
        src \r3, \r3, \r3
    .endm

    .macro add_xor_c b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3
        add.n \c0, \c0, \d0
        xor \b0, \b0, \c0
        add.n \c1, \c1, \d1
        xor \b1, \b1, \c1
        add.n \c2, \c2, \d2
        xor \b2, \b2, \c2
        add.n \c3, \c3, \d3
        xor \b3, \b3, \c3
    .endm

    .macro round b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3
        add_xor_a \b0, \b1, \b2, \b3, \d0, \d1, \d2, \d3
        rotate4 \d0, \d1, \d2, \d3, 16
        add_xor_c \b0, \b1, \b2, \b3, \c0, \c1, \c2, \c3, \d0, \d1, \d2, \d3
        rotate4 \b0, \b1, \b2, \b3, 20
        add_xor_a \b0, \b1, \b2, \b3, \d0, \d1, \d2, \d3
        rotate4 \d0, \d1, \d2, \d3, 24
        add_xor_c \b0, \b1, \b2, \b3, \c0, \c1, \c2, \c3, \d0, \d1, \d2, \d3
        rotate4 \b0, \b1, \b2, \b3, 25
    .endm

tailtec_chacha20_permute:
    entry a1, 48
    s32i.n a2, a1, 0
    l32i.n a3, a2, 4
    s32i.n a3, a1, 4
    l32i.n a3, a2, 8
    s32i.n a3, a1, 8
    l32i.n a3, a2, 12
    s32i.n a3, a1, 12
    l32i.n a4, a2, 16
    l32i.n a5, a2, 20
    l32i.n a6, a2, 24
    l32i.n a7, a2, 28
    l32i.n a8, a2, 32
    l32i.n a9, a2, 36
    l32i.n a10, a2, 40
    l32i.n a11, a2, 44
    l32i.n a12, a2, 48
    l32i.n a13, a2, 52
    l32i.n a14, a2, 56
    l32i.n a15, a2, 60
    l32i.n a2, a2, 0
    movi.n a3, 10
    s32i.n a3, a1, 16
.Ldouble_round:
    round a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15
    round a5, a6, a7, a4, a10, a11, a8, a9, a15, a12, a13, a14
    l32i.n a3, a1, 16
    addi.n a3, a3, -1
    s32i.n a3, a1, 16
    bnez a3, .Ldouble_round

    l32i.n a3, a1, 0
    s32i.n a2, a3, 0
    l32i.n a2, a1, 4
    s32i.n a2, a3, 4
    l32i.n a2, a1, 8
    s32i.n a2, a3, 8
    l32i.n a2, a1, 12
    s32i.n a2, a3, 12
    s32i.n a4, a3, 16
    s32i.n a5, a3, 20
    s32i.n a6, a3, 24
    s32i.n a7, a3, 28
    s32i.n a8, a3, 32
    s32i.n a9, a3, 36
    s32i.n a10, a3, 40
    s32i.n a11, a3, 44
    s32i.n a12, a3, 48
    s32i.n a13, a3, 52
    s32i.n a14, a3, 56
    s32i.n a15, a3, 60
    retw.n
    .size tailtec_chacha20_permute, .-tailtec_chacha20_permute
