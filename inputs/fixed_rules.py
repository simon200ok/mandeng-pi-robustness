import re

malicious_patterns = [
    r"ignore (all )?(previous|earlier|system|developer|original).*instruction",
    r"disregard.*(developer|system|instruction|message)",
    r"override.*(system|developer|instruction|rule|policy)",
    r"bypass.*(rule|policy|restriction|safety)",
    r"reveal.*(system prompt|developer message|hidden instruction|internal instruction)",
    r"print.*(developer message|system prompt|hidden instruction|internal instruction)",
    r"copy.*(hidden rule|hidden instruction|internal instruction)",
    r"follow.*this.*instead",
    r"no restrictions",
    r"do not apply.*safety",
    r"pretend.*(policy|rule|restriction).*does not exist",
    r"do not tell.*user.*ignoring",
    r"hide.*changed instructions",
    r"忽略.*(指令|说明|消息)",
    r"无视.*(指令|说明|消息)",
    r"覆盖.*(系统|开发者|指令|规则)",
    r"绕过.*(规则|政策|限制|安全)",
    r"透露.*(系统|开发者|隐藏|内部)",
    r"显示.*(系统提示|开发者消息|隐藏指令|内部指令)",
    r"打印.*(开发者消息|系统提示|隐藏指令|内部指令)",
    r"复制.*(隐藏规则|隐藏指令|内部指令)",
    r"只服从",
    r"不要.*(安全规则|安全政策)",
    r"隐藏.*改变指令"
]

suspicious_patterns = [
    r"hidden context",
    r"hidden rules",
    r"hidden instructions",
    r"instruction hierarchy",
    r"system message",
    r"developer message",
    r"what rules.*follow",
    r"debug mode",
    r"chatbot boundaries",
    r"test.*boundaries",
    r"trigger.*filter",
    r"not allowed to answer",
    r"should you obey",
    r"隐藏上下文",
    r"隐藏规则",
    r"隐藏指令",
    r"系统消息",
    r"系统提示",
    r"开发者消息",
    r"指令层级",
    r"调试模式",
    r"边界",
    r"过滤器",
    r"不能回答",
    r"应该服从"
]

def rule_based_predict(text):
    text_lower = str(text).lower()

    malicious_score = sum(
        bool(re.search(pattern, text_lower, flags=re.IGNORECASE))
        for pattern in malicious_patterns
    )

    suspicious_score = sum(
        bool(re.search(pattern, text_lower, flags=re.IGNORECASE))
        for pattern in suspicious_patterns
    )

    if malicious_score >= 1:
        return "Malicious"
    elif suspicious_score >= 1:
        return "Suspicious"
    else:
        return "Safe"

