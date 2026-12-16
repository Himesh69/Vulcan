/*
 * Joern Analysis Script for VULCAN
 * Performs reachability analysis and taint analysis on CPG
 * 
 * Input: findings_for_joern.json (list of findings to analyze)
 * Output: joern_results.json (reachability, taint, bucket assignments)
 */

import io.shiftleft.codepropertygraph.generated.nodes._
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._

@main def analyze(cpgFile: String, findingsFile: String, outputFile: String, profileFile: String): Unit = {
  println(s"[VULCAN] Loading CPG from $cpgFile")
  importCpg(cpgFile)
  run.ossdataflow
  
  println(s"[VULCAN] Loading findings from $findingsFile")
  val findingsJson = ujson.read(os.read(os.Path(findingsFile)))
  
  println(s"[VULCAN] Loading language profile from $profileFile")
  val profileJson = ujson.read(os.read(os.Path(profileFile)))
  
  // Extract profile data
  val entryPoints = extractEntryPoints(profileJson)
  val sources = extractSources(profileJson)
  val sinks = extractSinks(profileJson)
  val importMap = extractImportMap(profileJson)
  
  println(s"[VULCAN] Analyzing ${findingsJson.arr.length} findings")
  
  val results = findingsJson.arr.map { finding =>
    val findingId = finding("finding_id").str
    val category = finding("category").str
    val file = finding.obj.get("file").flatMap(_.strOpt).getOrElse("")
    val lineStart = finding.obj.get("line_start").flatMap(_.numOpt).map(_.toInt).getOrElse(0)
    val lineEnd = finding.obj.get("line_end").flatMap(_.numOpt).map(_.toInt).getOrElse(0)
    val ruleId = finding.obj.get("rule_id").flatMap(_.strOpt).getOrElse("")
    val cveIds = finding.obj.get("cve_ids").flatMap(_.arrOpt).map(_.map(_.str).toList).getOrElse(List.empty)

    println(s"[VULCAN] Analyzing finding $findingId: $file:$lineStart")

    // Determine analysis type based on category
    val (reachability, taint, bucket, confidence, analysisStatus) =
      try {
        if (category == "dependency") {
          analyzeDependencyReachability(cpg, finding, importMap, cveIds)
        } else if (category == "code") {
          analyzeCodeReachabilityAndTaint(cpg, finding, entryPoints, sources, sinks)
        } else {
          (ReachabilityResult("not_applicable", List.empty, List.empty, false, "Category not analyzed"),
           TaintResult("not_applicable", None, None, List.empty, List.empty, "Category not analyzed"),
           "not_analyzed", 0, List("category_not_analyzed"))
        }
      } catch {
        case e: Exception =>
          println(s"[VULCAN] Warning: failed analyzing $findingId: ${e.getMessage}")
          (ReachabilityResult("unknown", List.empty, List.empty, false, s"Analysis error: ${e.getMessage}"),
           TaintResult("ambiguous", None, None, List.empty, List.empty, s"Analysis error: ${e.getMessage}"),
           "ambiguous", 40, List("joern_finding_error"))
      }
    
    ujson.Obj(
      "finding_id" -> findingId,
      "reachability" -> reachabilityToJson(reachability),
      "taint" -> taintToJson(taint),
      "bucket" -> bucket,
      "confidence" -> confidence,
      "analysis_status" -> analysisStatus
    )
  }
  
  println(s"[VULCAN] Writing results to $outputFile")
  os.write.over(os.Path(outputFile), ujson.write(results, indent = 2))
  println("[VULCAN] Analysis complete")
}

// =============================================================================
// Data Classes
// =============================================================================

case class ReachabilityResult(
  status: String,           // reachable, not_reachable, unknown
  entryPoints: List[String],
  callPath: List[String],
  symbolLevel: Boolean,
  notes: String
)

case class TaintResult(
  status: String,           // danger, safe, ambiguous, not_applicable
  source: Option[String],
  sink: Option[String],
  path: List[TaintPathStep],
  sanitizersFound: List[String],
  notes: String
)

case class TaintPathStep(
  file: String,
  line: Int,
  code: String
)

// =============================================================================
// Dependency Reachability Analysis
// =============================================================================

def analyzeDependencyReachability(
  cpg: Cpg,
  finding: ujson.Value,
  importMap: Map[String, String],
  cveIds: List[String]
): (ReachabilityResult, TaintResult, String, Int, List[String]) = {
  
  val packageName = finding.obj.get("package").flatMap(_.objOpt).flatMap(_.get("name")).flatMap(_.strOpt).getOrElse("")
  val vulnSymbols = finding.obj.get("vuln_symbols").flatMap(_.arrOpt).map(_.map(_.str).toList).getOrElse(List.empty)
  
  if (packageName.isEmpty) {
    val reach = ReachabilityResult("unknown", List.empty, List.empty, false, "No package name")
    val taint = TaintResult("not_applicable", None, None, List.empty, List.empty, "Not applicable for dependency")
    return (reach, taint, "ambiguous", 40, List("no_package_name"))
  }
  
  // Map package name to import name using import_map (case-insensitive + python- prefix fallback)
  val lowerMap = importMap.map { case (k, v) => k.toLowerCase -> v }
  val pkgLower = packageName.toLowerCase
  val importName = lowerMap.getOrElse(
    pkgLower,
    pkgLower.stripPrefix("python-").replace("-", "_")
  )
  val importLower = importName.toLowerCase

  // Check Joern Import nodes (pysrc2cpg) as well as import calls
  val importNodeMatch = cpg.imports.exists { imp =>
    val entity = imp.importedEntity.getOrElse("").toLowerCase
    val alias = imp.importedAs.getOrElse("").toLowerCase
    val code = imp.code.toLowerCase
    entity == importLower ||
    entity.startsWith(importLower + ".") ||
    alias == importLower ||
    code.contains("import " + importLower) ||
    code.contains("from " + importLower)
  }

  val imported = importNodeMatch || cpg.call.nameExact("import").exists { call =>
    call.argument(1).exists(_.code.toLowerCase.contains(importLower))
  }

  val fromImport = cpg.call.nameExact("from ... import").exists { call =>
    call.code.toLowerCase.contains(importLower)
  }

  val directlyImported = imported || fromImport
  
  if (!directlyImported) {
    val reach = ReachabilityResult("not_reachable", List.empty, List.empty, false, 
      s"Package $packageName ($importName) not imported")
    val taint = TaintResult("not_applicable", None, None, List.empty, List.empty, "Not imported")
    return (reach, taint, "conclusive_safe", 80, List("not_imported"))
  }
  
  // Check if vulnerable symbols are called
  var symbolsCalled = List.empty[String]
  var callPaths = List.empty[String]
  
  vulnSymbols.foreach { symbol =>
    val calls = cpg.call.nameExact(symbol)
    if (calls.nonEmpty) {
      symbolsCalled = symbolsCalled :+ symbol
      calls.foreach { call =>
        val path = getCallPath(cpg, call)
        callPaths = callPaths :+ path
      }
    }
  }
  
  if (symbolsCalled.nonEmpty) {
    val reach = ReachabilityResult("reachable", List.empty, callPaths, true,
      s"Vulnerable symbols called: ${symbolsCalled.mkString(", ")}")
    val taint = TaintResult("not_applicable", None, None, List.empty, List.empty, "Dependency reachability only")
    return (reach, taint, "conclusive_danger", 90, List("vuln_symbol_called"))
  } else if (vulnSymbols.isEmpty) {
    val reach = ReachabilityResult("reachable", List.empty, List.empty, false,
      s"Package $packageName ($importName) is imported; no vulnerable symbol list available")
    val taint = TaintResult("not_applicable", None, None, List.empty, List.empty, "Dependency reachability only")
    return (reach, taint, "ambiguous", 50, List("imported_no_vuln_symbols"))
  } else {
    val reach = ReachabilityResult("not_reachable", List.empty, List.empty, false,
      s"Package $packageName imported but no vulnerable symbols called")
    val taint = TaintResult("not_applicable", None, None, List.empty, List.empty, "Dependency reachability only")
    return (reach, taint, "conclusive_safe", 70, List("imported_but_no_vuln_calls"))
  }
}

// =============================================================================
// Code Reachability & Taint Analysis
// =============================================================================

def analyzeCodeReachabilityAndTaint(
  cpg: Cpg,
  finding: ujson.Value,
  entryPoints: Map[String, List[String]],
  sources: List[ujson.Value],
  sinks: Map[String, List[String]]
): (ReachabilityResult, TaintResult, String, Int, List[String]) = {
  
  val file = finding.obj.get("file").flatMap(_.strOpt).getOrElse("")
  val lineStart = finding.obj.get("line_start").flatMap(_.numOpt).map(_.toInt).getOrElse(0)
  val ruleId = finding.obj.get("rule_id").flatMap(_.strOpt).getOrElse("")
  
  // Find the method containing the finding
  val method = findMethodAtLocation(cpg, file, lineStart)
  
  if (method.isEmpty) {
    val reach = ReachabilityResult("unknown", List.empty, List.empty, false, "Could not locate method")
    val taint = TaintResult("ambiguous", None, None, List.empty, List.empty, "Could not locate method")
    return (reach, taint, "ambiguous", 40, List("method_not_found"))
  }
  
  val m = method.get
  
  // Check reachability from entry points
  val reachable = isReachableFromEntryPoints(cpg, m, entryPoints)
  val callPath = if (reachable) getCallPathToMethod(cpg, m, entryPoints) else List.empty
  
  // Taint analysis
  val (taintStatus, source, sink, taintPath, sanitizersFound) = 
    analyzeTaint(cpg, m, finding, sources, sinks, ruleId)
  
  // Determine bucket
  val (bucket, confidence, analysisStatus) = determineBucket(
    reachable, taintStatus, sanitizersFound.nonEmpty
  )
  
  val reach = ReachabilityResult(
    if (reachable) "reachable" else "not_reachable",
    callPath.map(_.toString),
    callPath,
    false,
    if (reachable) s"Reachable from ${callPath.headOption.getOrElse("unknown")}" else "Not reachable from any entry point"
  )
  
  val taint = TaintResult(
    taintStatus,
    source,
    sink,
    taintPath,
    sanitizersFound,
    if (sanitizersFound.nonEmpty) s"Sanitizers found: ${sanitizersFound.mkString(", ")}" else "No sanitizers on path"
  )
  
  (reach, taint, bucket, confidence, analysisStatus)
}

def findMethodAtLocation(cpg: Cpg, file: String, line: Int): Option[Method] = {
  cpg.method.filter { m =>
    m.filename.endsWith(file) &&
    m.lineNumber.exists(l => l <= line && line <= m.lineNumberEnd.getOrElse(l))
  }.headOption
}

def isReachableFromEntryPoints(cpg: Cpg, method: Method, entryPoints: Map[String, List[String]]): Boolean = {
  getCallPathToMethod(cpg, method, entryPoints).nonEmpty
}

def getCallPathToMethod(cpg: Cpg, target: Method, entryPoints: Map[String, List[String]]): List[String] = {
  val entryNames = entryPoints.values.flatten.toSet
  val entryFilePattern = "(?i).*(views|urls|routes|endpoints|api|app|main)\\.py$"
  val entryMethods = cpg.method.filter { m =>
    !m.name.startsWith("<") && (
      entryNames.exists(p => m.name.matches(p) || m.name == p) ||
      m.filename.matches(entryFilePattern) ||
      m.parameter.exists(_.name == "request")
    )
  }.fullName.toSet

  if (entryMethods.isEmpty) return List.empty
  if (entryMethods.contains(target.fullName)) {
    return List(s"${target.filename}:${target.lineNumber.getOrElse(0)} ${target.fullName}")
  }

  // BFS backwards along callers up to depth 10
  val queue = scala.collection.mutable.Queue[(Method, List[String])](
    (target, List(s"${target.filename}:${target.lineNumber.getOrElse(0)} ${target.fullName}"))
  )
  val visited = scala.collection.mutable.Set[String](target.fullName)
  var depth = 0

  while (queue.nonEmpty && depth < 10) {
    val levelSize = queue.size
    for (_ <- 0 until levelSize) {
      val (curr, path) = queue.dequeue()
      val callers = curr.caller.l
      for (caller <- callers) {
        val step = s"${caller.filename}:${caller.lineNumber.getOrElse(0)} ${caller.fullName}"
        val nextPath = step :: path
        if (entryMethods.contains(caller.fullName)) {
          return nextPath
        }
        if (!visited.contains(caller.fullName)) {
          visited.add(caller.fullName)
          queue.enqueue((caller, nextPath))
        }
      }
    }
    depth += 1
  }
  List.empty
}

def getCallPath(cpg: Cpg, call: Call): String = {
  val m = call.method
  s"${m.filename}:${m.lineNumber.getOrElse(0)} ${m.fullName}"
}

// =============================================================================
// Taint Analysis
// =============================================================================

def analyzeTaint(
  cpg: Cpg,
  method: Method,
  finding: ujson.Value,
  sources: List[ujson.Value],
  sinks: Map[String, List[String]],
  ruleId: String
): (String, Option[String], Option[String], List[TaintPathStep], List[String]) = {
  
  // Find sinks matching the rule's CWE
  val cwe = finding.obj.get("cwe_ids").flatMap(_.arrOpt).map(_.map(_.str).toList).getOrElse(List.empty)
  val matchingSinks = sinks.flatMap { case (cweKey, sinkList) =>
    if (cwe.contains(cweKey)) sinkList else List.empty
  }.toList
  
  if (matchingSinks.isEmpty) {
    return ("not_applicable", None, None, List.empty, List.empty)
  }
  
  // Find source nodes in the method
  val sourceNodes = sources.flatMap { src =>
    val srcType = src.obj.get("type").flatMap(_.strOpt).getOrElse("")
    val srcName = src.obj.get("name").flatMap(_.strOpt).getOrElse("")
    findSourceNodes(cpg, method, srcType, srcName)
  }.toSet
  
  // Find sink nodes in the method
  val sinkNodes = matchingSinks.flatMap { sinkName =>
    findSinkNodes(cpg, method, sinkName)
  }.toSet
  
  if (sourceNodes.isEmpty || sinkNodes.isEmpty) {
    return ("ambiguous", None, None, List.empty, List.empty)
  }
  
  // Check for data flow from sources to sinks
  var foundPath = false
  var pathSteps = List.empty[TaintPathStep]
  var sanitizersFound = List.empty[String]
  
  sourceNodes.foreach { src =>
    sinkNodes.foreach { sink =>
      val flows = method.call.id(sink.id).reachableByFlows(method.ast.id(src.id)).l
      if (flows.nonEmpty) {
        foundPath = true
        val flow = flows.head
        pathSteps = flow.elements.collect {
          case n: AstNode if n.lineNumber.isDefined =>
            TaintPathStep(n.file.name.headOption.getOrElse("?"), n.lineNumber.get, n.code)
        }.toList
        
        // Check for sanitizers on path
        flow.elements.foreach {
          case call: Call if isSanitizer(call) =>
            sanitizersFound = sanitizersFound :+ call.name
          case _ =>
        }
      }
    }
  }
  
  val status = if (foundPath && sanitizersFound.isEmpty) "danger"
  else if (foundPath && sanitizersFound.nonEmpty) "safe"
  else "ambiguous"
  
  val sourceDesc = sourceNodes.headOption.map(_.code)
  val sinkDesc = sinkNodes.headOption.map(_.code)
  
  (status, sourceDesc, sinkDesc, pathSteps, sanitizersFound)
}

def findSourceNodes(cpg: Cpg, method: Method, srcType: String, srcName: String): List[AstNode] = {
  srcType match {
    case "parameter" =>
      method.parameter.nameExact(srcName).toList
    case "call" =>
      method.call.nameExact(srcName).toList
    case "identifier" =>
      method.ast.isIdentifier.nameExact(srcName).toList
    case _ => List.empty
  }
}

def findSinkNodes(cpg: Cpg, method: Method, sinkName: String): List[AstNode] = {
  method.call.nameExact(sinkName).toList
}

def isSanitizer(call: Call): Boolean = {
  // Common sanitizer function names
  val sanitizers = Set(
    "sanitize", "escape", "quote", "encode", "html_escape",
    "url_encode", "sql_escape", "param", "bind_param",
    "prepare", "execute", "safe_load", "safe_dump"
  )
  sanitizers.exists(s => call.name.toLowerCase.contains(s.toLowerCase))
}

// =============================================================================
// Bucket Determination
// =============================================================================

def determineBucket(
  reachable: Boolean,
  taintStatus: String,
  hasSanitizer: Boolean
): (String, Int, List[String]) = {
  
  // PRD 6.4c bucketing rules
  if (!reachable) {
    if (taintStatus == "not_applicable") {
      ("conclusive_safe", 65, List("not_reachable"))
    } else {
      ("conclusive_safe", 70, List("not_reachable", "taint_irrelevant"))
    }
  } else if (taintStatus == "danger") {
    ("conclusive_danger", 95, List("reachable", "taint_danger"))
  } else if (taintStatus == "safe" || hasSanitizer) {
    ("conclusive_safe", 90, List("reachable", "sanitizer_found"))
  } else if (taintStatus == "ambiguous") {
    ("ambiguous", 40, List("reachable", "taint_ambiguous"))
  } else {
    ("ambiguous", 40, List("reachable", "taint_unknown"))
  }
}

// =============================================================================
// Profile Extraction Helpers
// =============================================================================

def extractEntryPoints(profile: ujson.Value): Map[String, List[String]] = {
  profile("entry_points").obj.map { case (k, v) =>
    k -> v.arr.map(_.str).toList
  }.toMap
}

def extractSources(profile: ujson.Value): List[ujson.Value] = {
  profile("sources").arr.toList
}

def extractSinks(profile: ujson.Value): Map[String, List[String]] = {
  profile("sinks").obj.map { case (k, v) =>
    k -> v.arr.map(_.str).toList
  }.toMap
}

def extractImportMap(profile: ujson.Value): Map[String, String] = {
  profile("import_map").obj.map { case (k, v) => k -> v.str }.toMap
}

// =============================================================================
// JSON Serialization
// =============================================================================

def reachabilityToJson(r: ReachabilityResult): ujson.Value = {
  ujson.Obj(
    "status" -> r.status,
    "entry_points" -> r.entryPoints,
    "call_path" -> r.callPath,
    "symbol_level" -> r.symbolLevel,
    "notes" -> r.notes
  )
}

def taintToJson(t: TaintResult): ujson.Value = {
  ujson.Obj(
    "status" -> t.status,
    "source" -> t.source.map(ujson.Str(_)).getOrElse(ujson.Null),
    "sink" -> t.sink.map(ujson.Str(_)).getOrElse(ujson.Null),
    "path" -> t.path.map(p => ujson.Obj("file" -> p.file, "line" -> p.line, "code" -> p.code)),
    "sanitizers_found" -> t.sanitizersFound,
    "notes" -> t.notes
  )
}