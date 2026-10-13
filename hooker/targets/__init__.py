"""Target-specific modules.

hooker/ is general: devices, memory, hardware breakpoints, gates. It knows nothing about
any particular game. What a specific target needs -- which struct, which gate byte, which
offsets -- lives here and is imported explicitly by that target's module, so the boundary
is visible in the import rather than buried in a general class.
"""