// A small program with known layouts and behaviour, built by the tests as a Windows PE with a
// PDB and as a Linux ELF. No runtime library.
struct Vec3 {
    float x, y, z;
};

struct Actor {
    virtual int Tick(float dt);
    virtual void Destroy();
    Vec3 location;
    unsigned hidden : 1;
    unsigned ticking : 3;
    int health;
    const char *label;
    void Heal(int amount);
    Vec3 Location() const;
};

struct Pawn : Actor {
    Pawn *owner;
    int ammo;
    int Fire(int count);
};

extern "C" int _fltused = 0;
int g_total;

__attribute__((noinline)) int Actor::Tick(float dt) {
    location.x += dt;
    return health;
}

__attribute__((noinline)) void Actor::Destroy() { health = 0; }

__attribute__((noinline)) void Actor::Heal(int amount) {
    health += amount;
    if (health > 100) health = 100;
}

__attribute__((noinline)) Vec3 Actor::Location() const { return location; }

__attribute__((noinline)) int Pawn::Fire(int count) {
    ammo -= count;
    owner->Heal(count);
    owner->label = "fired";
    g_total += ammo;
    return owner->Tick(0.5f);
}

// On Linux this is the x87 80-bit type, which the decompiler has to be told about.
long double g_scale;
__attribute__((noinline)) void Stretch() { g_scale = g_scale * 3; }

Pawn g_pawn;

// Never comes back, under a name no list knows: only its code says so.
__attribute__((noinline)) void Halt() { __builtin_trap(); }

__attribute__((noinline)) int Checked(int v) {
    if (v < 0) Halt();
    return v * 7;
}

extern "C" int start() {
    g_pawn.owner = &g_pawn;
    Vec3 at = g_pawn.Location();
    g_pawn.Destroy();
    return Checked(g_pawn.Fire(3)) + static_cast<int>(at.x);
}
