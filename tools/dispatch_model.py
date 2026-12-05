"""sub_4E1393 (CStage:: 41-branch S2C dispatcher) 的逐行转写。

转写自 CA.exe.c 第 199889-200490 行。目标是**机械枚举** opcode→handler，
避免人工推导加减链时出错。任何一次转写都必须能由 docs/12 的原始行号复核。
"""


def dispatch(v3: int):
    """返回 (handler 列表, 是否走到 LABEL_152)。"""
    acts = []
    lbl152 = False
    u16 = v3 & 0xFFFF

    def L(x):
        acts.append(x)

    if u16 <= 0x1F:                                    # 199955
        if u16 == 31:
            L("slot56")                                # 199959
        elif u16 > 0xE:                                # 199961
            v7 = u16 - 16
            if v7 != 0:
                v8 = v7 - 2
                if v8 != 0:
                    v9 = v8 - 1
                    if v9 == 0:
                        L("slot55")                    # 199972
                        return acts, False
                    if v9 == 2:
                        L("slot53")                # 199976
                else:
                    L("slot49")                    # 199983  (u32,u32 -> this[49])
            else:
                L("sub_4DD3B1")                        # 199988
        elif u16 == 14:
            L("slot50")                                # 199993
        else:
            v4 = u16 - 9
            if v4 != 0:
                v5 = v4 - 1
                if v5 != 0:
                    v6 = v5 - 2
                    if v6 != 0:
                        if v6 == 1:
                            L("slot48")            # 200007
                    else:
                        L("sub_65D0EF")                # 200011
                else:
                    L("sub_65D2A1"); L("sub_661200")   # 200016-17
            else:
                L("sub_4DAA8D")                        # 200022
        return acts, True

    if u16 > 0xED:                                     # 200027
        if u16 > 0x137:                                # 200029
            if u16 > 0x16A:                            # 200031
                v38 = u16 - 363
                if v38 != 0:
                    v39 = v38 - 1
                    if v39 != 0:
                        v40 = v39 - 1
                        if v40 == 0:
                            L("sub_4DC058")            # 200042
                            return acts, False
                        v41 = v40 - 1
                        if v41 == 0:
                            L("sub_4DC046")            # 200048
                            return acts, False
                        v42 = v41 - 1
                        if v42 == 0:
                            L("sub_4DC06A")            # 200054
                            return acts, False
                        v43 = v42 - 7
                        if v43 != 0:
                            if v43 == 7:
                                L("sub_630792(,2)")    # 200062
                                return acts, False
                        else:
                            L("slot54")                # 200068
                    else:
                        L("sub_4DF80E")                # 200073
                else:
                    L("sub_4DBFD2")                    # 200078
                return acts, True
            if u16 == 362:                             # 200082
                L("TimeGiftYouSelectedWiningUser")     # 200091
                return acts, False
            v28 = u16 - 315                            # 200133
            if v28 != 0:
                v29 = v28 - 2
                if v29 == 0:
                    L("sub_4DBF28")                    # 200139
                    return acts, False
                v30 = v29 - 1
                if v30 == 0:
                    L("sub_4DC913")                    # 200145
                    return acts, False
                v31 = v30 - 1
                if v31 == 0:
                    L("sub_4E11B6")                    # 200151
                    return acts, False
                v32 = v31 - 1
                if v32 == 0:
                    L("sub_4DC9E8")                    # 200157
                    return acts, False
                v33 = v32 - 2
                if v33 != 0:
                    if v33 != 4:
                        return acts, True
                else:
                    L("echo->C2S363")                  # 200168-174
                if True:  # flag25
                    L("[flag25] sub_5CAF16(u8)")       # 200180
                return acts, False
            L("sub_4E092D")                            # 200185
        else:
            if u16 != 311:                             # 200189
                if u16 > 0x104:                        # 200191
                    v21 = u16 - 263
                    if v21 == 0:
                        L("sub_618615(u8,u32)")        # 200196-198
                        return acts, False
                    v22 = v21 - 4
                    if v22 != 0:
                        v23 = v22 - 1
                        if v23 != 0:
                            v24 = v23 - 1
                            if v24 == 0:
                                L("sub_4DAAA7")        # 200210
                                return acts, False
                            v25 = v24 - 11
                            if v25 != 0:
                                v26 = v25 - 18
                                if v26 != 0:
                                    if v26 == 8:
                                        L("sub_5B78E7")  # 200220
                                else:
                                    L("sub_4DFC86")      # 200224
                            else:
                                L("sub_4DE88D")          # 200229
                        else:
                            L("sub_4DD5B0")              # 200234
                    else:
                        L("sub_4DBF1D")                  # 200239
                    return acts, True
                if u16 == 260:
                    L("slot81(u8)")                        # 200246
                    return acts, True
                if u16 == 240: L("sub_4C5168");  return acts, True
                if u16 == 248: L("sub_4DBE62");  return acts, True
                if u16 == 250: L("sub_63FA88");  return acts, False
                if u16 == 251: L("sub_63DD3F");  return acts, False
                if u16 == 252: L("sub_63FD1D"); L("slot78"); return acts, False
                if u16 == 253: L("sub_63FC3C");  return acts, False
                if u16 == 254: L("sub_63FCE9"); L("slot79"); return acts, False
                if u16 == 256: L("sub_4DB778");  return acts, True
                return acts, True
            L("sub_4E0571")                            # 200285
        return acts, True
    if u16 == 237:                                     # 200315
        L("sub_4DC567")
        return acts, True
    if u16 <= 0xBC:                                    # 200320
        if u16 == 188:
            L("slot76")                                # 200324
            return acts, False
        if u16 > 0x48:
            v13 = u16 - 78
            if v13 != 0:
                v14 = v13 - 1
                if v14 != 0:
                    v15 = v14 - 2
                    if v15 != 0:
                        v16 = v15 - 10
                        if v16 != 0:
                            v17 = v16 - 9
                            if v17 == 0:
                                L("sub_4DBE0A")        # 200344
                                return acts, False
                            v18 = v17 - 24
                            if v18 != 0:
                                if v18 == 1:
                                    L("sub_4DB54F")    # 200351
                            else:
                                L("sub_4DCE4B")        # 200355
                        else:
                            L("sub_4DB9A9")            # 200360
                    else:
                        L("sub_4DB987")                # 200365
                else:
                    L("sub_4DB449")                    # 200370
            else:
                L("sub_4DB48D")                        # 200375
        elif u16 == 72:
            L("sub_4C5051")                           # 200380
        elif u16 > 0x40:
            v11 = u16 - 65
            if v11 == 0:
                L("sub_4DB594")                        # 200387
                return acts, False
            v12 = v11 - 1
            if v12 == 0:
                L("sub_4DB677")                        # 200393
                return acts, False
            if v12 == 3:
                L("sub_4C50F2")                        # 200397
        else:
            if u16 == 64:
                L("sub_4DB638")                        # LABEL_35
            elif u16 == 48:
                L("sub_4BF108"); return acts, False
            elif u16 == 53:
                return acts, False
            elif u16 == 58:
                L("sub_6631B1"); return acts, False
            elif u16 == 61:
                L("sub_4DB638"); return acts, False
        return acts, True
    # tail switch: 189..237
    tail = {189: "sub_4DB3E7", 191: "sub_4DBE57", 192: "sub_4BBE30",
            196: "sub_4DB622", 198: "sub_4DB62D", 201: "sub_4DB5DB",
            204: "sub_4DB643", 206: "sub_50BED9", 207: "sub_5515D9",
            208: "sub_4DEF00", 211: "sub_4DB8F5", 213: "slot59",
            224: "sub_4DB992", 232: "slot61", 235: "sub_4DBDE4"}
    if u16 in tail:
        L(tail[u16])
        if u16 in (189, 206, 207, 211, 213, 224, 232, 235):
            return acts, True
        return acts, True
    return acts, True


if __name__ == "__main__":
    for op in range(0, 400):
        acts, lbl = dispatch(op)
        if acts:
            print(f"{op:3d} -> {', '.join(acts)}{'  [LABEL_152]' if lbl else ''}")
