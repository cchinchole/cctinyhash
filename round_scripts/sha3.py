#RHO
R = [[0]*5 for _ in range(5)]
x, y = 1, 0
for t in range(24):
    R[x][y] = ((t+1)*(t+2)//2) % 64
    x, y = y, (2*x + 3*y) % 5

#PI
for oy in range(5):
    parts = []
    for ox in range(5):
        sx, sy = (ox + 3*oy) % 5, ox
        parts.append(f"{sx + 5*sy}, {R[sx][sy]}")
    print(f"SHA3_ROUND_ROW(E, A, {oy}, {', '.join(parts)});")
