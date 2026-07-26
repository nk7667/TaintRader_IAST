package com.iast.demo.handler;

import com.iast.demo.core.CallChain;
import com.iast.demo.core.IastLogger;
import com.iast.demo.core.TaintContext;
import com.iast.demo.core.TaintTag;
import com.iast.demo.util.AgentEarlyLog;

/**
 * Propagator Handler —— 污点传播回调
 *
 * 防递归策略：所有 Handler 方法在执行期间设置 inHandler=true，
 * 避免日志打印等内部操作触发二次 toString() 回调
 */
public class PropagatorHandler {

    public static void onSqlPrepareExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        System.out.println("[IAST DEBUG] onSqlPrepareExit: ENTER, inRequest=" + TaintContext.isInRequest() + ", argTainted=" + TaintContext.isTainted(arg) + ", arg=" + (arg != null ? truncateStr(arg.toString(), 80) : "null") + ", returnType=" + (returnValue != null ? returnValue.getClass().getName() : "null"));
        if (returnValue == null || arg == null) {
            return;
        }
        if (!TaintContext.isInRequest()) {
            return;
        }
        if (TaintContext.isInHandler()) {
            return;
        }

        TaintContext.setInHandler(true);
        try {
            if (TaintContext.isTainted(arg)) {
                TaintContext.propagateTaint(arg, returnValue, returnValue.getClass().getSimpleName() + ".prepare(sql)");
                addCallChain(returnValue.getClass().getSimpleName() + ".prepare", returnValue);
                System.out.println("[IAST DEBUG] onSqlPrepareExit: taint propagated to " + returnValue.getClass().getSimpleName());
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onFileCtorExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || thisObj == null || arg == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint：
            // File.<init>(String/URI) 构造新 File 对象，其 toString() 可能与 taintStringMap 中的值相同，
            // 导致 propagateTaint 的 !isTainted(target) 检查跳过传播，File 对象未加入 taintMap。
            // 修复 BenchmarkTest02560 等 FN（File 对象污点未传播到 FileInputStream Sink）。
            boolean argObjLevel = TaintContext.isObjectLevelTaint(arg);
            boolean argValueLevel = TaintContext.isTainted(arg);
            // 诊断日志：仅当 arg 为 String 时打印，定位 File.<init>(String) Propagator 是否生效。
            // 同时打印对象级与值级检查结果，识别"值级命中但对象级未命中"的传播断裂场景。
            if (arg instanceof String) {
                System.out.println("[pt-debug] File.<init>: arg=" + truncateStr(arg.toString(), 60)
                    + ", argObjLevel=" + argObjLevel
                    + ", argValueLevel=" + argValueLevel
                    + ", fileClass=" + thisObj.getClass().getSimpleName());
            }
            if (argObjLevel) {
                TaintContext.forcePropagateTaint(arg, thisObj, thisObj.getClass().getSimpleName() + ".<init>(arg)");
                addCallChain(thisObj.getClass().getSimpleName() + ".<init>", thisObj);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    /**
     * URI.<init>(...) EXIT 回调 —— 检查构造函数参数的污点，传播到 URI 对象。
     * 用于 File.<init>(URI) 链路：URI 对象被标记污点后，FileCtorUriPropagatorMethodVisitor
     * 会把污点从 URI 对象传播到 File 对象。
     *
     * 与 onFileCtorExit 逻辑相同，只是用于 URI 类。
     */
    public static void onUriCtorExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || thisObj == null || arg == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint（同 onFileCtorExit 理由）
            boolean argTainted = TaintContext.isObjectLevelTaint(arg);
            // 诊断日志：定位 URI 构造函数污点传播断裂点
            System.out.println("[pt-debug] URI.<init>: arg=" + truncateStr(arg.toString(), 60)
                + ", argObjLevel=" + argTainted
                + ", argClass=" + arg.getClass().getName());
            if (argTainted) {
                TaintContext.forcePropagateTaint(arg, thisObj, "URI.<init>(arg)");
                addCallChain("URI.<init>", thisObj);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    /**
     * File.<init>(File, String) / File.<init>(String, String) EXIT 回调
     * 检查第二个参数（child String）的 taint，传播到 File 对象
     * PropagatorTransformer 在 EXIT 位置注入 onFileCtor2ArgExit(this, this, childString)
     * 注意：childString 位于本地变量 slot 2（实例方法第二个参数）
     */
    public static void onFileCtor2ArgExit(Object returnValue, Object thisObj, Object childString) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || thisObj == null || childString == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint（同 onFileCtorExit 理由）
            if (TaintContext.isObjectLevelTaint(childString)) {
                TaintContext.forcePropagateTaint(childString, thisObj, "File.<init>(2-arg)");
                addCallChain("File.<init>(2-arg)", thisObj);
                IastLogger.debug("[IAST] Propagator传播: File.<init>(2-arg), childTainted=true");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onConcatExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查：仅当 thisObj/arg 是同一污点对象引用时才传播，
            // 避免参数名（如 "answer"）通过 addTaintValueOnly 进入 taintStringMap 后
            // 被值级匹配命中，导致 StringBuilder.append(arg) 误传播到非用户数据。
            boolean thisTainted = TaintContext.isObjectLevelTaint(thisObj);
            boolean argTainted = TaintContext.isObjectLevelTaint(arg);

            if (thisTainted || argTainted) {
                Object taintSource = thisTainted ? thisObj : arg;
                String propagator = thisTainted ? "String.concat(this)" : "String.concat(arg)";
                TaintContext.propagateTaint(taintSource, returnValue, propagator);
                addCallChain("String.concat", returnValue);
                IastLogger.debug("[IAST] Propagator传播: " + propagator
                        + " → \"" + truncate(returnValue.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    /**
     * StringBuilder.<init>(String) EXIT 回调 —— 传播 arg（String 参数）污点到 StringBuilder 对象。
     *
     * 修复 Thing2.doSomething 路径：
     *   Thing2 返回 new StringBuilder(i).toString()，returnValue != arg（refEq=false），
     *   onThingDoSomethingExit 不传播。需要 StringBuilder.<init>(String) 把 arg 污点
     *   传播到 StringBuilder 对象，再通过 StringBuilder.toString 传播到返回值。
     */
    public static void onStringBuilderCtorExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || thisObj == null || arg == null) return;
        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint（同 onFileCtorExit 理由）：
            // StringBuilder 是新对象，不在 taintMap 中，forcePropagateTaint 确保传播。
            boolean argObjLevel = TaintContext.isObjectLevelTaint(arg);
            if (arg instanceof String) {
                System.out.println("[pt-debug] StringBuilder.<init>: arg=" + truncateStr(arg.toString(), 60)
                    + ", argObjLevel=" + argObjLevel);
            }
            if (argObjLevel) {
                TaintContext.forcePropagateTaint(arg, thisObj, "StringBuilder.<init>(arg)");
                addCallChain("StringBuilder.<init>", thisObj);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onStringBuilderAppendExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            // thisObj 是 StringBuilder，非 String，isTainted ≡ isObjectLevelTaint，无需改。
            // arg 使用对象级检查：避免参数名（如 "answer"）通过 addTaintValueOnly
            // 仅进入 taintStringMap 后被值级匹配命中，导致误传播到非用户数据。
            boolean thisTainted = TaintContext.isTainted(thisObj);
            boolean argTainted = TaintContext.isObjectLevelTaint(arg);

            // 诊断日志：定位 StringBuilder.append 污点传播断裂点
            if (arg != null && arg instanceof String) {
                System.out.println("[pt-debug] StringBuilder.append: arg=" + truncateStr(arg.toString(), 60)
                    + ", argTainted=" + argTainted
                    + ", thisTainted=" + thisTainted
                    + ", argClass=" + arg.getClass().getName());
            }

            if (thisTainted || argTainted) {
                Object taintSource = thisTainted ? thisObj : arg;
                String propagator = thisTainted ? "StringBuilder.append(this)" : "StringBuilder.append(arg)";
                TaintContext.propagateTaint(taintSource, returnValue, propagator);
                addCallChain("StringBuilder.append", returnValue);
                IastLogger.debug("[IAST] Propagator传播: " + propagator);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onStringBufferAppendExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            // 与 StringBuilder.append 同理：arg 使用对象级检查防止值级误传播
            boolean thisTainted = TaintContext.isTainted(thisObj);
            boolean argTainted = TaintContext.isObjectLevelTaint(arg);

            if (thisTainted || argTainted) {
                Object taintSource = thisTainted ? thisObj : arg;
                String propagator = thisTainted ? "StringBuffer.append(this)" : "StringBuffer.append(arg)";
                TaintContext.propagateTaint(taintSource, returnValue, propagator);
                addCallChain("StringBuffer.append", returnValue);
                IastLogger.debug("[IAST] Propagator传播: " + propagator);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onBuilderToStringExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null || thisObj == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint：
            // StringBuilder.toString 返回新 String 对象，其值可能与 taintStringMap 中的值相同，
            // 导致 propagateTaint 的 !isTainted(target) 检查跳过传播，fileName 未加入 taintMap。
            // 修复 BenchmarkTest02560 等 FN（fileName 污点未传播到 File.<init> Propagator）。
            if (TaintContext.isObjectLevelTaint(thisObj)) {
                String builderType = thisObj.getClass().getSimpleName();
                TaintContext.forcePropagateTaint(thisObj, returnValue, builderType + ".toString(this)");
                addCallChain(builderType + ".toString", returnValue);
                IastLogger.debug("[IAST] Propagator传播: " + builderType + ".toString(this)"
                        + " → \"" + truncate(returnValue.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onUrlDecodeExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint：
            // URLDecoder.decode 返回新 String 对象，其值可能与 taintStringMap 中的值相同，
            // 导致 propagateTaint 的 !isTainted(target) 检查跳过传播，returnValue 未加入 taintMap。
            // 修复 BenchmarkTest02560/02561/02562/02564/02565/02567/02569 等 FN。
            if (TaintContext.isObjectLevelTaint(arg)) {
                TaintContext.forcePropagateTaint(arg, returnValue, "URLDecoder.decode(arg)");
                addCallChain("URLDecoder.decode", returnValue);
                IastLogger.debug("[IAST] Propagator传播: URLDecoder.decode(arg)"
                        + " → \"" + truncate(returnValue.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onStringConcatFactorySimpleConcatExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromThisOrArg(
                returnValue,
                thisObj,
                arg,
                "StringConcatHelper.simpleConcat",
                "StringConcatHelper.simpleConcat(left)",
                "StringConcatHelper.simpleConcat(right)");
    }

    public static void onStringFormatExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromArrayOrObject(returnValue, arg, "String.format", "String.format(args)");
    }

    public static void onStringReplaceExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromThisOrArg(returnValue, thisObj, arg, "String.replace", "String.replace(this)", "String.replace(arg)");
    }

    public static void onSubstringExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromThis(returnValue, thisObj, "String.substring", "String.substring(this)");
    }

    public static void onCaseConvertExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromThis(returnValue, thisObj, "String.caseConvert", "String.caseConvert(this)");
    }

    public static void onStringValueOfExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromArrayOrObject(returnValue, arg, "String.valueOf", "String.valueOf(arg)");
    }

    public static void onTrimExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromThis(returnValue, thisObj, "String.trim", "String.trim(this)");
    }

    public static void onSplitExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            // split 返回 String[]，如果 this 被标记为污点，则数组及每个元素都标记
            if (thisObj != null && TaintContext.isTainted(thisObj)) {
                TaintContext.propagateTaint(thisObj, returnValue, "String.split(this)");
                // 为数组中每个 String 元素标记污点
                if (returnValue instanceof String[]) {
                    String[] parts = (String[]) returnValue;
                    for (String part : parts) {
                        if (part != null) {
                            TaintContext.propagateTaint(thisObj, part, "String.split(this)");
                        }
                    }
                }
                addCallChain("String.split", returnValue);
                IastLogger.debug("[IAST] Propagator传播: String.split(this) → " + returnValue.getClass().getSimpleName());
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onNewStringFromBytesExit(Object newStringObj, Object unused, Object byteArg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || newStringObj == null) return;

        TaintContext.setInHandler(true);
        try {
            boolean byteArgTainted = byteArg != null && TaintContext.isTainted(byteArg);
            boolean byteArgObjLevel = byteArg != null && TaintContext.isObjectLevelTaint(byteArg);
            // 诊断日志：定位 new String(byte[]) 污点传播断裂点
            System.out.println("[pt-debug] new String(byte[]): ret=" + truncateStr(newStringObj.toString(), 50)
                + ", byteArgTainted=" + byteArgTainted
                + ", byteArgObjLevel=" + byteArgObjLevel
                + ", byteArgClass=" + (byteArg != null ? byteArg.getClass().getName() : "null"));
            if (byteArgTainted) {
                // 使用 forcePropagateTaint 而非 propagateTaint：
                // new String(byte[]) 产生的新 String 可能与原始 param 值相同（如 "testvalue"），
                // isTainted(newString) 通过 taintStringMap 值级匹配返回 true，
                // 导致 propagateTaint 跳过传播，新 String 未加入 taintMap（对象级）。
                // 后续 StringBuilder.append(newString) 使用 isObjectLevelTaint 检查返回 false，传播链断裂。
                TaintContext.forcePropagateTaint(byteArg, newStringObj, "new String(byte[])");
                addCallChain("String.<init>(byte[])", newStringObj);
                IastLogger.debug("[IAST] Propagator传播: new String(byte[]) → \""
                        + truncate(newStringObj.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onReaderCtorExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || thisObj == null || arg == null) return;

        TaintContext.setInHandler(true);
        try {
            if (TaintContext.isTainted(arg)) {
                TaintContext.propagateTaint(arg, thisObj, thisObj.getClass().getSimpleName() + ".<init>(arg)");
                addCallChain(thisObj.getClass().getSimpleName() + ".<init>", thisObj);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onPathsGetExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            Object source = findTaintedStringLikeSource(arg);
            if (source != null) {
                TaintContext.propagateTaint(source, returnValue, "Paths.get(arg)");
                addCallChain("Paths.get", returnValue);
                IastLogger.debug("[IAST] Propagator传播: Paths.get(arg)"
                        + " → \"" + truncate(returnValue.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onBase64DecodeExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            Object source = findTaintedStringLikeSource(arg);
            if (source != null) {
                TaintContext.propagateTaint(source, returnValue, "Base64.decode(arg)");
                addCallChain("Base64.decode", returnValue);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onBase64EncodeExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            Object source = findTaintedSource(arg);
            if (source != null) {
                TaintContext.propagateTaint(source, returnValue, "Base64.encodeToString(arg)");
                addCallChain("Base64.encodeToString", returnValue);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onStringGetBytesExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        // 诊断日志：移到 inHandler 检查之前，即使 inHandler=true 也能打印
        if (TaintContext.isInRequest() && thisObj != null && thisObj instanceof String && returnValue != null) {
            boolean thisTainted = TaintContext.isTainted(thisObj);
            boolean thisObjLevel = TaintContext.isObjectLevelTaint(thisObj);
            boolean inHandler = TaintContext.isInHandler();
            System.out.println("[pt-debug] String.getBytes: this=" + truncateStr(thisObj.toString(), 50)
                + ", thisTainted=" + thisTainted
                + ", thisObjLevel=" + thisObjLevel
                + ", inHandler=" + inHandler
                + ", retClass=" + returnValue.getClass().getName());
        }
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            // 诊断日志：setInHandler(true) 后再次检查 isTainted
            boolean thisTaintedAfter = thisObj != null && TaintContext.isTainted(thisObj);
            System.out.println("[pt-debug] String.getBytes after setInHandler: thisTaintedAfter=" + thisTaintedAfter);
            if (thisTaintedAfter) {
                TaintContext.propagateTaint(thisObj, returnValue, "String.getBytes(this)");
                addCallChain("String.getBytes", returnValue);
                System.out.println("[pt-debug] String.getBytes 传播后: retObjLevel=" + TaintContext.isObjectLevelTaint(returnValue));
                IastLogger.debug("[IAST] Propagator传播: String.getBytes(this) → byte[]");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    /**
     * List.add(E) EXIT 回调 — 空实现。
     * 不传播污点到容器，依赖 IdentityHashMap 对象引用追踪：
     * 同一 String 对象从 list 中 get 出来仍是同一引用，自动带污点。
     * 移除容器级传播可消除 ArrayList 过度传播 FP（如 remove 后 get 到安全元素被误标污点）。
     */
    public static void onListAddExit(Object returnValue, Object thisObj, Object arg) {
        // 空实现：不传播污点到容器对象
    }

    /**
     * List.get(int) / List.remove(int) EXIT 回调 — 空实现。
     * 不传播污点，依赖 IdentityHashMap 对象引用追踪：
     * get 返回的如果是之前 add 的同一污点对象，IdentityHashMap 直接命中。
     * 安全元素（如 "moresafe"）与污点对象不同引用，不会被误标。
     */
    public static void onListGetExit(Object returnValue, Object thisObj, Object arg) {
        // 空实现：不传播污点，依赖对象引用级追踪
    }

    /**
     * HashMap.put(K, V) EXIT 回调 — 空实现。
     * 不传播污点到容器，消除 HashMap 过度传播 FP：
     * map.put("keyA","safe"); put("keyB",param); get("keyA") 不应返回污点。
     */
    public static void onMapPutExit(Object returnValue, Object thisObj, Object arg) {
        // 空实现：不传播污点到容器对象
    }

    /**
     * HashMap.get(K) EXIT 回调 — 空实现。
     * 不传播污点（包括 key→value 传播），消除 HashMap 过度传播 FP。
     * 返回值如果是之前 put 的同一污点对象，IdentityHashMap 自动命中。
     */
    public static void onMapGetExit(Object returnValue, Object thisObj, Object arg) {
        // 空实现：不传播污点，依赖对象引用级追踪
    }

    /**
     * File.getAbsolutePath() / getCanonicalPath() / toPath() EXIT 回调。
     * 将 File 对象的污点传播到返回的 String/Path。
     */
    public static void onFileGetPathExit(Object returnValue, Object thisObj, Object arg) {
        propagateFromThis(returnValue, thisObj, "File.getPath", "File.getPath(this)");
    }

    public static void onCookieGetValueExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            if (thisObj != null && TaintContext.isTainted(thisObj)) {
                TaintContext.propagateTaint(thisObj, returnValue, "Cookie.getValue()");
                addCallChain("Cookie.getValue", returnValue);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onThingDoSomethingExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            // 使用引用相等检查（refEq）替代对象级检查：
            // - Thing1.doSomething: return i; → returnValue == arg，refEq=true，传播 ✓
            // - Thing2.doSomething: return new StringBuilder(i).toString(); → returnValue != arg，
            //   refEq=false。Thing2 的污点通过 StringBuilder.<init>(String) + toString 传播链修复。
            //
            // 00951 等 FP 根因：
            //   bar = (7*18)+106 > 200 ? "This_should_always_happen" : param;
            //   条件为 true → bar = "This_should_always_happen"（常量），returnValue != arg
            //   若用 isObjectLevelTaint(arg) 检查，arg=param 是污点，会误传播到常量 returnValue → FP
            //   用 refEq 检查，returnValue != arg，不传播 → FP 消除
            boolean argTainted = arg != null && TaintContext.isObjectLevelTaint(arg);
            boolean refEq = arg != null && returnValue == arg;
            // 诊断日志：保留以验证 FP 消除效果
            System.out.println("[pt-debug] onThingDoSomethingExit: thisClass="
                + (thisObj != null ? thisObj.getClass().getName() : "static")
                + ", argObjLevel=" + argTainted
                + ", refEq=" + refEq
                + ", ret=" + truncateStr(returnValue.toString(), 40));
            if (argTainted && refEq) {
                TaintContext.forcePropagateTaint(arg, returnValue, "Thing.doSomething(arg)");
                addCallChain("Thing.doSomething", returnValue);
                IastLogger.debug("[IAST] Propagator传播: Thing.doSomething(arg)");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    /**
     * App 类 Propagator 专用 handler —— 保留 returnValue == arg 引用相等检查。
     *
     * App 类自动插桩匹配签名 (HttpServletRequest, String) → String 的所有方法，
     * 其中可能包含非传播器方法（如返回硬编码安全值的方法）。
     * 引用相等检查确保仅当返回值就是输入参数本身时才传播，消除 FP。
     */
    public static void onAppClassPropagatorExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint：
            // App 类 doSomething 返回 param 时（refEq=true），param 可能因前序 Propagator
            //（如 URLDecoder.decode）的值级匹配而未加入 taintMap，导致 isObjectLevelTaint(arg)=false。
            // 但如果 arg 是对象级污点，使用 forcePropagateTaint 确保 returnValue 加入 taintMap，
            // 绕过 propagateTaint 的 !isTainted(target) 检查。
            // 修复 BenchmarkTest02560/02561/02562/02564/02565/02567/02569 等 FN。
            boolean argTainted = arg != null && TaintContext.isObjectLevelTaint(arg);
            boolean refEq = arg != null && returnValue == arg;
            // 诊断日志：确认 onAppClassPropagatorExit 实际触发
            System.out.println("[pt-debug] onAppClassPropagatorExit: thisClass="
                + (thisObj != null ? thisObj.getClass().getName() : "static")
                + ", argTainted=" + argTainted
                + ", refEq=" + refEq
                + ", ret=" + truncateStr(returnValue.toString(), 40));
            if (argTainted && refEq) {
                TaintContext.forcePropagateTaint(arg, returnValue, "AppClass.doSomething(arg)");
                addCallChain("AppClass.doSomething", returnValue);
                IastLogger.debug("[IAST] Propagator传播: AppClass.doSomething(arg)");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onXPathCompileExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            boolean argTainted = arg != null && TaintContext.isTainted(arg);
            boolean retTainted = TaintContext.isTainted(returnValue);
            System.out.println("[xpathi-debug] onXPathCompileExit: arg=" + (arg != null ? truncateStr(arg.toString(), 80) : "null")
                + ", argTainted=" + argTainted
                + ", retType=" + (returnValue != null ? returnValue.getClass().getName() : "null")
                + ", retTainted=" + retTainted
                + ", thisClass=" + (thisObj != null ? thisObj.getClass().getName() : "null"));
            if (argTainted) {
                TaintContext.propagateTaint(arg, returnValue, "XPath.compile(expression)");
                addCallChain("XPath.compile", returnValue);
                IastLogger.debug("[IAST] Propagator传播: XPath.compile(expression) → XPathExpression");
                System.out.println("[xpathi-debug] onXPathCompileExit: taint propagated to XPathExpression, retTaintedAfter=" + TaintContext.isTainted(returnValue));
            } else {
                System.out.println("[xpathi-debug] onXPathCompileExit: arg NOT tainted, skip propagation");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onToCharArrayExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            if (thisObj != null && TaintContext.isTainted(thisObj)) {
                TaintContext.propagateTaint(thisObj, returnValue, "String.toCharArray(this)");
                addCallChain("String.toCharArray", returnValue);
                IastLogger.debug("[IAST] Propagator传播: String.toCharArray(this) → char[]");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onEnumerationNextExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;
        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + propagateTaint（非 force）：
            // - isObjectLevelTaint(thisObj): 仅当 Enumeration 对象本身被标记为对象级污点时才传播
            // - propagateTaint（非 force）: 不绕过 !isTainted(target) 检查
            //
            // 不能使用 forcePropagateTaint：会导致字符串常量池中的字面量（如 "barbarians_at_the_gate"）
            // 被加入 taintMap，后续 onThingDoSomethingExit 的 isObjectLevelTaint 检查误判为污点，触发 84 例 FP。
            //
            // 00219 等 FN 的修复不依赖 force：header name（如 "CustomHeader"）是新 String 对象，
            // 不在 taintStringMap 中，propagateTaint 的 !isTainted(target) 检查通过，正常传播。
            boolean thisObjLevel = TaintContext.isObjectLevelTaint(thisObj);
            if (returnValue instanceof String) {
                System.out.println("[pt-debug] Enumeration.nextElement: ret=" + truncateStr(returnValue.toString(), 60)
                    + ", thisObjLevel=" + thisObjLevel
                    + ", retClass=" + returnValue.getClass().getSimpleName());
            }
            if (thisObj != null && thisObjLevel) {
                TaintContext.propagateTaint(thisObj, returnValue, "Enumeration.nextElement()");
                addCallChain("Enumeration.nextElement", returnValue);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    private static void propagateFromThis(Object returnValue, Object thisObj, String methodName, String propagator) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null || thisObj == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint：
            // substring/trim/toLowerCase 等返回新 String 对象，其值可能与 taintStringMap 中的值相同，
            // 导致 propagateTaint 的 !isTainted(target) 检查跳过传播，returnValue 未加入 taintMap。
            // 修复 BenchmarkTest02560 等 FN（queryString.substring 链路）。
            if (TaintContext.isObjectLevelTaint(thisObj)) {
                TaintContext.forcePropagateTaint(thisObj, returnValue, propagator);
                addCallChain(methodName, returnValue);
                IastLogger.debug("[IAST] Propagator传播: " + propagator);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    private static void propagateFromThisOrArg(Object returnValue, Object thisObj, Object arg,
                                               String methodName, String thisPropagator, String argPropagator) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            // 使用对象级检查 + forcePropagateTaint：
            // concat/replace/StringBuilder.append 等返回新 String/StringBuilder 对象，
            // 其值可能与 taintStringMap 中的值相同，导致 propagateTaint 的 !isTainted(target) 检查跳过传播。
            // 使用 forcePropagateTaint 确保 returnValue 加入 taintMap。
            boolean thisTainted = TaintContext.isObjectLevelTaint(thisObj);
            boolean argTainted = TaintContext.isObjectLevelTaint(arg);
            if (thisTainted || argTainted) {
                Object source = thisTainted ? thisObj : arg;
                String propagator = thisTainted ? thisPropagator : argPropagator;
                TaintContext.forcePropagateTaint(source, returnValue, propagator);
                addCallChain(methodName, returnValue);
                IastLogger.debug("[IAST] Propagator传播: " + propagator);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    private static void propagateFromArrayOrObject(Object returnValue, Object arg,
                                                   String methodName, String propagator) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null || arg == null) return;

        TaintContext.setInHandler(true);
        try {
            Object source = findTaintedSource(arg);
            if (source != null) {
                TaintContext.propagateTaint(source, returnValue, propagator);
                addCallChain(methodName, returnValue);
                IastLogger.debug("[IAST] Propagator传播: " + propagator);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    private static Object findTaintedSource(Object arg) {
        if (TaintContext.isTainted(arg)) {
            return arg;
        }
        if (arg instanceof Object[]) {
            Object[] arr = (Object[]) arg;
            for (Object item : arr) {
                if (TaintContext.isTainted(item)) {
                    return item;
                }
            }
        }
        return null;
    }

    private static Object findTaintedStringLikeSource(Object arg) {
        if (arg == null) return null;
        if (TaintContext.isTainted(arg)) {
            return arg;
        }
        if (arg instanceof String) {
            String argStr = (String) arg;
            java.util.Map<String, com.iast.demo.core.TaintTag> valueMap = TaintContext.getTaintStringMap();
            if (valueMap.containsKey(argStr)) {
                return arg;
            }
            if (argStr.length() >= 3) {
                for (java.util.Map.Entry<String, com.iast.demo.core.TaintTag> entry : valueMap.entrySet()) {
                    String taintedValue = entry.getKey();
                    if (taintedValue != null && taintedValue.length() >= 3 && argStr.contains(taintedValue)) {
                        return arg;
                    }
                }
            }
        }
        return null;
    }

    private static void addCallChain(String methodName, Object returnValue) {
        CallChain chain = new CallChain();
        chain.setEventType("leavePropagator");
        chain.setMethodName(methodName);
        chain.setReturnObject(returnValue);
        TaintContext.addCallChain(chain);
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "null";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }

    private static String truncateStr(String s, int maxLen) {
        if (s == null) return "null";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}
