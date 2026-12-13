/*
 * Joern Analysis Script for VULCAN
 * Performs reachability analysis and taint analysis on CPG
 * 
 * Input: findings_for_joern.json (list of findings to analyze)
 * Output: joern_results.json (reachability, taint, bucket assignments)
 */

import io.shiftleft.codepropertygraph.generated.nodes._
import io.shiftleft.codepropertygraph.generated.{Cpg, CpgPropertyGraph}
import io.shiftleft.semanticcpg.language._

@main def analyze(cpgFile: String, findingsFile: String, outputFile: String, profileFile: String): Unit = {
  println(s"[VULCAN] Loading CPG from $cpgFile")
  val cpg = io.shiftleft.codepropertygraph.Cpg.at(cpgFile)
  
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
    val file = finding("file").strOpt.getOrElse("")
    val lineStart = finding("line_start").numOpt.map(_.toInt).getOrElse(0)
    val lineEnd = finding("line_end").numOpt.map(_.toInt).getOrElse(0)
    val ruleId = finding("rule_id").strOpt.getOrElse("")
    val cveIds = finding("cve_ids").arr.map(_.str).toList
    
    println(s"[VULCAN] Analyzing finding $findingId: $file:$lineStart")
    
    // Determine analysis type based on category
    val (reachability, taint, bucket, confidence, analysisStatus) = 
      if (category == "dependency") {
        analyzeDependencyReachability(cpg, finding, importMap, cveIds)
      } else if (category == "code") {
        analyzeCodeReachabilityAndTaint(cpg, finding, entryPoints, sources, sinks)
      } else {
        (ReachabilityResult("not_applicable", List.empty, List.empty, false, "Category not analyzed"),
         TaintResult("not_applicable", None, None, List.empty, List.empty, "Category not analyzed"),
         "not_analyzed", 0, List("category_not_analyzed"))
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
  
  val packageName = finding("package")("name").strOpt.getOrElse("")
  val vulnSymbols = finding("vuln_symbols").arrOpt.map(_.map(_.str).toList).getOrElse(List.empty)
  
  if (packageName.isEmpty) {
    val reach = ReachabilityResult("unknown", List.empty, List.empty, false, "No package name")
    val taint = TaintResult("not_applicable", None, None, List.empty, List.empty, "Not applicable for dependency")
    return (reach, taint, "ambiguous", 40, List("no_package_name"))
  }
  
  // Map package name to import name using import_map
  val importName = importMap.getOrElse(packageName, packageName)
  
  // Find all call sites that import this package
  val imported = cpg.call.nameExact("import").filter { call =>
    call.argument(1).exists(_.code.contains(importName))
  }.size > 0
  
  val fromImport = cpg.call.nameExact("from ... import").filter { call =>
    call.code.contains(importName)
  }.size > 0
  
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
  
  val file = finding("file").str
  val lineStart = finding("line_start").num.toInt
  val ruleId = finding("rule_id").str
  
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
    m.location.exists { loc =>
      loc.filename.endsWith(file) && 
      loc.lineNumber.exists(l => l <= line && line <= loc.lineNumberEnd.getOrElse(l))
    }
  }.headOption
}

def isReachableFromEntryPoints(cpg: Cpg, method: Method, entryPoints: Map[String, List[String]]): Boolean = {
  // Get all entry point methods
  val entryMethods = entryPoints.flatMap { case (decorator, methods) =>
    cpg.method.nameExact(methods: _*)
  }.toSet
  
  if (entryMethods.isEmpty) return false
  
  // Check if there's a call path from any entry point to our method
  val reachable = cpg.reachable(method, entryMethods.toList)
  reachable.nonEmpty
}

def getCallPathToMethod(cpg: Cpg, target: Method, entryPoints: Map[String, List[String]]): List[String] = {
  val entryMethods = entryPoints.flatMap { case (decorator, methods) =>
    cpg.method.nameExact(methods: _*)
  }.toList
  
  if (entryMethods.isEmpty) return List.empty
  
  // Use Joern's reachable to get path
  val paths = cpg.pathsTo(target, entryMethods)
  paths.flatMap { path =>
    path.elements.map {
      case m: Method => s"${m.filename.getOrElse("?")}:${m.lineNumber.getOrElse(0)} ${m.fullName}"
      case c: Call => s"${c.filename.getOrElse("?")}:${c.lineNumber.getOrElse(0)} ${c.name}"
      case _ => "?"
    }
  }.headOption.map(_.toList).getOrElse(List.empty)
}

def getCallPath(cpg: Cpg, call: Call): String = {
  val method = call.method
  method.map(m => s"${m.filename.getOrElse("?")}:${m.lineNumber.getOrElse(0)} ${m.fullName}").getOrElse("unknown")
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
  val cwe = finding("cwe_ids").arrOpt.map(_.map(_.str).toList).getOrElse(List.empty)
  val matchingSinks = sinks.flatMap { case (cweKey, sinkList) =>
    if (cwe.contains(cweKey)) sinkList else List.empty
  }.toList
  
  if (matchingSinks.isEmpty) {
    return ("not_applicable", None, None, List.empty, List.empty)
  }
  
  // Find source nodes in the method
  val sourceNodes = sources.flatMap { src =>
    val srcType = src("type").str
    val srcName = src("name").str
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
      val paths = cpg.reachable(sink, src)
      if (paths.nonEmpty) {
        foundPath = true
        val path = paths.head
        pathSteps = path.elements.collect {
          case n: AstNode if n.filename.isDefined && n.lineNumber.isDefined =>
            TaintPathStep(n.filename.get, n.lineNumber.get, n.code.getOrElse(""))
        }.toList
        
        // Check for sanitizers on path
        path.elements.foreach {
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
  
  val sourceDesc = if (sourceNodes.nonEmpty) Some(sourceNodes.head.code.getOrElse("")) else None
  val sinkDesc = if (sinkNodes.nonEmpty) Some(sinkNodes.head.code.getOrElse("")) else None
  
  (status, sourceDesc, sinkDesc, pathSteps, sanitizersFound)
}

def findSourceNodes(cpg: Cpg, method: Method, srcType: String, srcName: String): List[AstNode] = {
  srcType match {
    case "parameter" =>
      method.parameter.nameExact(srcName).toList
    case "call" =>
      method.call.nameExact(srcName).toList
    case "identifier" =>
      method.identifier.nameExact(srcName).toList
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
    "source" -> t.source,
    "sink" -> t.sink,
    "path" -> t.path.map(p => ujson.Obj("file" -> p.file, "line" -> p.line, "code" -> p.code)),
    "sanitizers_found" -> t.sanitizersFound,
    "notes" -> t.notes
  )
}