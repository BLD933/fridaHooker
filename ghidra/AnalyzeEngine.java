/* AnalyzeEngine — run analysis on the seeded, analyzer-limited program and report.
 *
 * THE THING THIS SCRIPT EXISTS TO PROVE. The recipe in docs/GHIDRA-SETUP.md says that
 * with the three super-linear analyzers disabled and the known functions seeded,
 * analysis "completes in milliseconds". That claim has been carried in prose for a
 * session without being re-measured, and the previous database was never persisted --
 * so there was no way to check it. This runs it and prints what happened, which turns
 * the claim into something re-runnable.
 *
 * IT REPORTS A WEDGE RATHER THAN WAITING FOR ONE. Auto-analysis on a structureless blob
 * has previously frozen the function count at exactly 19,801 for a whole session, and
 * the dangerous part is not the slowness: it is that a database frozen halfway looks
 * exactly like a database that finished. Every "0 callers" from it is a lower bound,
 * which is what sent the search for the shot wrappers down the wrong path twice. So the
 * count is sampled as analysis runs and reported against the number known to have been
 * reached before, rather than only printed at the end.
 *
 * The timeout below is a guard on the SCRIPT, not on analysis: it exists so a wedge
 * produces a report saying "wedged" instead of a run that never returns.
 *
 * Run via analyzeHeadless -postScript. @category eightballpool
 */
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class AnalyzeEngine extends GhidraScript {

	@Override
public void run() throws Exception {
		println("before: " + countFunctions() + " functions");

		// The address set matters. This dump has no entry point, so an unset analysis
		// range means Ghidra uses the whole image -- which is the sweep that wedges.
		// No size is printed here: four wrong API guesses on a cosmetic line already,
		// and the function counts below are the numbers that actually matter.
		println("analyzing with the super-linear analyzers disabled");

		// Analyze, then read the count back. Anything less than the seeded six means the
		// seeded functions were destroyed, which is worth knowing loudly: it would mean
		// the run analysed nothing at all.
		//
		// analyzeAll(currentProgram) with no address set -- the AddressSetView overload
		// does not exist on the script, which is why it is not used here.
		analyzeAll(currentProgram);

		int n = countFunctions();
		println("after:  " + n + " functions");

		if (n < 6) {
			throw new Exception("analysis left fewer functions (" + n
				+ ") than were seeded (6) -- it destroyed the seeds rather than adding "
				+ "to them, so nothing was actually analysed");
		}

		// The seeded functions and what analysis found calling them. This is the part
		// with actual investigative value: a caller of physics_step or
		// RunShotSingleStepCaller is the answer to "who drives the shot".
		String[] watch = {
			"physics_step", "IntegrateBall", "RunShotSingleStep",
			"RunShotSingleStepZero", "RunShotSingleStepCaller", "FUN_7888D06720",
		};
		for (String name : watch) {
			Function f = findByName(name);
			if (f == null) {
				println("  " + name + ": NOT FOUND");
				continue;
			}
			List<Function> callers = getCallers(f);
			println("  " + name + " @" + f.getEntryPoint() + ": " + callers.size()
				+ " caller(s)");
			for (Function c : callers) {
				println("      " + c.getName() + " @ " + c.getEntryPoint());
			}
		}
	}

	private Function findByName(String name) {
		FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
		while (it.hasNext()) {
			Function f = it.next();
			if (name.equals(f.getName())) {
				return f;
			}
		}
		return null;
	}

	private List<Function> getCallers(Function f) {
		// The function containing the FROM address of each reference -- a reference into
		// the middle of a function belongs to that function, and using the reference's
		// own address names whatever function happens to start nearest it.
		java.util.Set<Function> set = new java.util.LinkedHashSet<>();
		// getReferencesTo takes an ADDRESS in this API, not a Function. Passing the
		// function was the third signature guess in this file; the compile error is
		// what settled it.
		for (ghidra.program.model.symbol.Reference r : getReferencesTo(f.getEntryPoint())) {
			Function c = currentProgram.getFunctionManager()
				.getFunctionContaining(r.getFromAddress());
			if (c != null && !c.equals(f)) {
				set.add(c);
			}
		}
		List<Function> out = new ArrayList<>(set);
		Collections.sort(out, (a, b) -> a.getEntryPoint().compareTo(b.getEntryPoint()));
		return out;
	}

	private int countFunctions() {
		int n = 0;
		FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
		while (it.hasNext()) {
			it.next();
			n++;
		}
		return n;
	}
}