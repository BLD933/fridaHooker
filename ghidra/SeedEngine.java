/* SeedEngine — prepare the engine dump for analysis, the way GHIDRA-SETUP.md says.
 *
 * WHY A SCRIPT AT ALL. The MCP bridge imports into an in-memory copy: /eng_ghidra.bin
 * reported "edits apply but cannot be saved", so the analysis would be discarded the
 * moment the program closed. Every name this project has was transcribed by hand out of
 * such a session, and symbols.json is still the only record. Headless with a real
 * project on disk is what makes the result survive.
 *
 * THE THREE ANALYZERS. Auto-analysis on a 70 MB structureless blob is not a discovery
 * pass, it is a hang: the count froze at exactly 19,801 for a whole session. Create
 * Address Tables, Embedded Media and Basic Constant Reference Analyzer are super-linear
 * with no entry point to anchor them. Disabled here BEFORE anything runs, because by the
 * time the count has stopped moving it is already wedged.
 *
 * THE SEEDS. Addresses already established by live probing and recorded in
 * docs/CALLING-GAME-PHYSICS.md. They are FILE OFFSETS in the table below and get added to
 * the image base, because this dump was imported at base 0 and every offset in the docs
 * is measured from the mapping start. Seeding gives analysis anchors instead of making it
 * sweep 70 MB to rediscover them.
 *
 * Analysis is deliberately NOT run here. This script leaves a prepared, seeded program
 * that analyzeHeadless can finish in milliseconds, and reports what it did so a run that
 * silently did nothing is visible.
 *
 * Run via analyzeHeadless -postScript. @category eightballpool
 */
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import java.util.Map;

public class SeedEngine extends GhidraScript {

	/* File offsets, from docs/CONSOLIDATED.md section 4 (build 4035). The runtime
	 * addresses in the docs have the engine base added to them; these do not, because
	 * this dump is the mapping as loaded and its base is not known at import time. */
	private static final String[][] SEEDS = {
		{"3A94DD4", "physics_step"},
		{"3A90FD8", "IntegrateBall"},
		{"3A9583C", "RunShotSingleStep"},
		{"3A9579C", "RunShotSingleStepZero"},
		{"3A93720", "FUN_7888D06720"},
		{"39587F4", "RunShotSingleStepCaller"},
	};

	@Override
	public void run() throws Exception {
		println("image base: " + currentProgram.getImageBase());

		// The recipe's step 3. setAnalysisOption takes (program, optionName, value) -- the
		// name is the analyzer's own, as it appears under Analyze > Auto Analyze, and the
		// value is the STRING "false". The four-argument form used first does not exist,
		// so the recipe's analyzer names are the thing that had to be checked, not assumed.
		String[] off = {
			"Create Address Tables",
			"Embedded Media",
			"Basic Constant Reference Analyzer",
		};

		// The REAL option names, from Ghidra itself. Taking these from the program rather
		// than from docs/GHIDRA-SETUP.md matters: if a name is wrong the setter silently
		// does nothing, analysis then wedges exactly as before, and the run still looks
		// like it succeeded. Listing what actually exists turns a silent miss into a
		// visible one.
		Map<String, String> present = getCurrentAnalysisOptionsAndValues(currentProgram);
		println("  " + present.size() + " analysis options present in this program");

		int disabled = 0;
		for (String name : off) {
			// Options are keyed "Category.Name", so match on the tail: the recipe's names
			// are what the GUI shows, which is the part after the dot.
			String match = null;
			for (String key : present.keySet()) {
				String tail = key.contains(".") ? key.substring(key.indexOf('.') + 1) : key;
				if (tail.equalsIgnoreCase(name)) {
					match = key;
					break;
				}
			}
			if (match == null) {
				println("  disable " + name + ": NOT FOUND under any name");
				continue;
			}
			try {
				setAnalysisOption(currentProgram, match, "false");
				disabled++;
				println("  disable " + name + " (as \"" + match + "\"): now = "
					+ getCurrentAnalysisOptionsAndValues(currentProgram).get(match));
			}
			catch (Exception e) {
				println("  disable " + name + " FAILED: " + e.getMessage());
			}
		}
		println("disabled " + disabled + " of " + off.length + " super-linear analyzers");
		if (disabled < off.length) {
			// Not fatal, but this is THE known cause of the wedge, so it is reported
			// rather than left for someone to discover as a twenty-minute hang later.
			println("WARNING: fewer analyzers were disabled than expected -- if analysis "
				+ "stalls, this is why. Options containing 'Address Table', 'Embedded' "
				+ "or 'Constant Reference' were:");
			for (Map.Entry<String, String> e : present.entrySet()) {
				String k = e.getKey().toLowerCase();
				if (k.contains("address table") || k.contains("embedded")
					|| k.contains("constant reference")) {
					println("    " + e.getKey() + " = " + e.getValue());
				}
			}
		}

		// The recipe's step 4. Seeded rather than discovered, because discovery on a blob
		// this size is the thing that wedges.
		int seeded = 0, failed = 0;
		for (String[] s : SEEDS) {
			try {
				Address a = currentProgram.getAddressFactory()
					.getDefaultAddressSpace().getAddress(Long.parseLong(s[0], 16));
				Function f = createFunction(a, s[1]);
				if (f != null) {
					seeded++;
					println("  seeded " + s[1] + " at " + a);
				} else {
					failed++;
					println("  FAILED to seed " + s[1] + " at " + a);
				}
			}
			catch (Exception e) {
				failed++;
				println("  FAILED " + s[1] + ": " + e.getMessage());
			}
		}
		println("seeded " + seeded + ", failed " + failed);
		if (seeded == 0) {
			throw new Exception("no functions were seeded -- the prepared program is "
				+ "useless, so failing here rather than letting analysis run blind");
		}

		// Left for analyzeHeadless to finish. Running analysis from here would put it on
		// the same thread as this script and lose the ability to see it complete.
		println("prepared; analysis left to the headless driver");
	}
}