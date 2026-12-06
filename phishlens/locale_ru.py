"""Русский перевод интерфейса PhishLens."""

RU = {
    # ---------------------------------------------------------------- навигация и общее
    "URL Structure Phishing Detector": "Обнаружение фишинга по структуре URL",
    "Analyzer": "Анализ",
    "Message check": "Проверка письма",
    "Batch": "Список",
    "Robustness lab": "Устойчивость",
    "Method": "Метод",
    "Experiments": "Эксперименты",
    "Integration": "Интеграция",
    "History": "История",
    "Demo": "Демо",
    "Interface language": "Язык интерфейса",
    "footer.project": "PhishLens · метод SSA-CSA · магистерская диссертация «Development of a Method for Phishing "
                      "Detection Using URL Structure Analysis»",
    "Runs fully offline · no URL is opened or sent anywhere": "Работает полностью офлайн · ссылки не открываются и "
                                                             "никуда не отправляются",
    "Request failed": "Запрос не выполнен",
    "Please enter a URL (up to 4000 characters).": "Введите URL (не длиннее 4000 символов).",
    "Please enter a URL.": "Введите URL.",
    "Paste the text of the message.": "Вставьте текст сообщения.",
    "No URLs found.": "Ссылки не найдены.",

    # ---------------------------------------------------------------- вердикты
    "Phishing": "Фишинг",
    "Legitimate": "Легитимная",
    "High risk": "Высокий риск",
    "Elevated risk": "Повышенный риск",
    "Low risk": "Низкий риск",
    "Minimal risk": "Минимальный риск",
    "Trusted domain": "Доверенный домен",
    "phishing": "фишинг",
    "legit": "легит.",
    "legitimate": "легитимный",

    # ---------------------------------------------------------------- анализ
    "Is this link a phishing trap?": "Эта ссылка — фишинговая ловушка?",
    "index.lead": "PhishLens выносит решение <b>только по структуре URL</b> — до того, как страница будет открыта. "
                  "Гибридная модель машинного обучения (сегментный структурный анализ + символьные n-граммы) "
                  "объясняет каждое своё решение.",
    "Paste a URL, e.g. http://paypal.com.secure-login.info/verify": "Вставьте URL, например "
                                                                     "http://paypal.com.secure-login.info/verify",
    "Analyze": "Проверить",
    "Try:": "Примеры:",
    "paypal.com (real)": "paypal.com (настоящий)",
    "paypal subdomain trick": "paypal в поддомене",
    "microsoft on firebase": "microsoft на firebase",
    "kaspl.kz (typo)": "kaspl.kz (опечатка)",
    "IDN homoglyph": "IDN-гомоглиф",
    "halyk look-alike": "двойник halyk",
    "IP + brand": "IP + бренд",
    "gauge.phishing": "вероятность<br>фишинга",
    "Structural view (SSA · LightGBM)": "Структурное представление (SSA · LightGBM)",
    "Lexical view (char n-grams · LR)": "Лексическое представление (n-граммы · ЛР)",
    "Download PDF report": "Скачать PDF-отчёт (англ.)",
    "Test robustness →": "Проверить устойчивость →",
    "Findings": "Находки",
    "URL anatomy": "Анатомия URL",
    "structural segmentation with the Public Suffix List": "структурная сегментация по Public Suffix List",
    "Character evidence map": "Карта вклада символов",
    "heat.subtitle": "какие символы склоняли лексическую модель к <span class=\"tag red\">фишингу</span> или "
                     "<span class=\"tag green\">легитимности</span>",
    "Why? Top feature contributions": "Почему? Главные вклады признаков",
    "SHAP values of the structural model, log-odds": "значения SHAP структурной модели, лог-шансы",
    "Structural feature profile": "Профиль структурных признаков",
    "Analysed in {ms} ms": "Проверено за {ms} мс",
    "meta-learner weights: structural {s}, lexical {l}": "веса мета-модели: структурная {s}, лексическая {l}",
    'ML verdict "phishing" ({p}) overridden by the optional reputation layer':
        "вердикт модели «фишинг» ({p}) отменён необязательным слоем репутации",
    "Registered domain": "Регистрируемый домен",
    "Subdomain": "Поддомен",
    "Public suffix": "Публичный суффикс",
    "Path": "Путь",
    "Query": "Запрос",
    "Scheme": "Схема",
    "Host": "Хост",
    "IP address": "IP-адрес",
    "Port": "Порт",
    "Fragment": "Фрагмент",
    "Credentials": "Учётные данные",
    "Unicode (IDN) form": "Юникод-форма (IDN)",
    "(shared platform)": "(общая платформа)",
    "legitimate evidence": "признаки легитимности",
    "phishing evidence": "признаки фишинга",
    "← towards legitimate": "← к легитимности",
    "towards phishing →": "к фишингу →",
    "Global": "Глобальные",
    "Segments": "Сегменты",
    "Brand position (BPI)": "Позиция бренда (BPI)",
    "Naturalness": "Естественность",
    "Feature": "Признак",
    "Value": "Значение",

    # ---------------------------------------------------------------- находки
    "Domain belongs to a known brand": "Домен принадлежит известному бренду",
    "The registered domain <b>{dom}</b> is an official domain of {brands}.":
        "Регистрируемый домен <b>{dom}</b> — официальный домен {brands}.",
    "Look-alike characters (homoglyph attack)": "Похожие символы (атака гомоглифами)",
    "<b>{label}</b> imitates <b>{target}</b> by replacing characters with visually similar ones.":
        "<b>{label}</b> имитирует <b>{target}</b>, заменяя символы визуально похожими.",
    "Typosquatting": "Тайпсквоттинг",
    "The domain <b>{label}</b> is one edit away from the brand <b>{target}</b>.":
        "Домен <b>{label}</b> отличается от бренда <b>{target}</b> одним символом.",
    "Brand inside a foreign domain (combosquatting)": "Бренд внутри чужого домена (комбосквоттинг)",
    "The domain contains <b>{brands}</b>, but <b>{dom}</b> is not owned by that brand.":
        "Домен содержит <b>{brands}</b>, но <b>{dom}</b> этому бренду не принадлежит.",
    "Brand name placed in the subdomain": "Название бренда в поддомене",
    "<b>{brands}</b> appears in the subdomain, while the real owner of the URL is <b>{dom}</b>.":
        "<b>{brands}</b> стоит в поддомене, а настоящий владелец адреса — <b>{dom}</b>.",
    "Brand name in the path of a foreign domain": "Название бренда в пути чужого домена",
    "<b>{brands}</b> appears in the path although the site is <b>{dom}</b>.":
        "<b>{brands}</b> встречается в пути, хотя сайт — <b>{dom}</b>.",
    "Brand name in the query string": "Название бренда в параметрах",
    "<b>{brands}</b> appears in URL parameters.": "<b>{brands}</b> встречается в параметрах URL.",
    "IP address instead of a domain name": "IP-адрес вместо доменного имени",
    "Legitimate services rarely ask users to visit a raw IP address.":
        "Легитимные сервисы почти никогда не отправляют пользователя на голый IP-адрес.",
    "'@' credential trick": "Уловка с «@»",
    "Text before '@' is ignored by the browser - the real host is after it.":
        "Браузер игнорирует текст до «@» — настоящий хост стоит после него.",
    "Internationalised (IDN) domain": "Интернационализированный домен (IDN)",
    "Unicode form: <b>{u}</b>.": "Юникод-форма: <b>{u}</b>.",
    "Shared / free hosting platform": "Общая или бесплатная хостинг-платформа",
    "The site is hosted under <b>{suffix}</b>, where anyone can create a subdomain.":
        "Сайт размещён на <b>{suffix}</b>, где поддомен может создать кто угодно.",
    "URL shortener": "Сокращатель ссылок",
    "The final destination is hidden behind a shortening service.": "Конечный адрес скрыт за сервисом сокращения ссылок.",
    "Lure words in the host name": "Слова-приманки в имени хоста",
    "Words such as login / verify / secure / account in the host name are typical for credential-phishing domains.":
        "Слова вроде login / verify / secure / account в имени хоста типичны для доменов, крадущих учётные данные.",
    "Lure words in path": "Слова-приманки в пути",
    "The path contains several words typical of login or payment pages.":
        "Путь содержит несколько слов, типичных для страниц входа или оплаты.",
    "Embedded URL": "Вложенный URL",
    "Another URL is embedded in the path or query (possible open redirect).":
        "В путь или параметры вложен другой URL (возможен открытый редирект).",
    "E-mail address in the URL": "Адрес эл. почты в URL",
    "Personalised phishing links often carry the victim's e-mail address.":
        "Персонализированные фишинговые ссылки часто содержат адрес почты жертвы.",
    "Machine-generated tokens": "Машинно сгенерированные фрагменты",
    "Some segments look random (high Markov surprise) - typical for phishing kits and disposable infrastructure.":
        "Часть сегментов выглядит случайной (высокая «неожиданность» по марковской модели) — это типично для "
        "фишинг-китов и одноразовой инфраструктуры.",
    "Deep subdomain chain": "Длинная цепочка поддоменов",
    "{n} subdomain levels may be used to push the real domain out of view on mobile screens.":
        "{n} уровней поддоменов могут вытеснить настоящий домен за край экрана смартфона.",
    "Script / executable resource": "Скрипт или исполняемый файл",
    "The path points to a server-side script or executable file.":
        "Путь указывает на серверный скрипт или исполняемый файл.",
    "Reputation layer: trusted domain": "Слой репутации: доверенный домен",
    "(optional deployment layer - not part of the ML score).":
        "(необязательный эксплуатационный слой — не входит в оценку модели).",
    "No explicit red flags": "Явных тревожных признаков нет",
    "No rule-based warning was triggered - see the model contributions below.":
        "Ни одно правило не сработало — смотрите вклады признаков модели ниже.",

    # ---------------------------------------------------------------- признаки (80)
    "URL length": "Длина URL",
    "Number of dots": "Число точек",
    "Number of hyphens": "Число дефисов",
    "Number of underscores": "Число подчёркиваний",
    "Number of slashes": "Число слешей",
    "Question marks": "Вопросительные знаки",
    "'=' signs": "Знаки «=»",
    "'&' signs": "Знаки «&»",
    "'@' signs": "Знаки «@»",
    "'~' signs": "Знаки «~»",
    "'%' signs": "Знаки «%»",
    "'+' signs": "Знаки «+»",
    "Number of digits": "Число цифр",
    "Digit ratio": "Доля цифр",
    "Letter ratio": "Доля букв",
    "Special-character ratio": "Доля спецсимволов",
    "Upper-case ratio": "Доля заглавных букв",
    "Character entropy of URL": "Энтропия символов URL",
    "Uses HTTPS": "Использует HTTPS",
    "'www' prefix": "Префикс «www»",
    "Explicit port": "Явно указан порт",
    "Credentials before '@'": "Учётные данные перед «@»",
    "Percent-encoded characters": "Символы в %-кодировке",
    "URL embedded in path/query": "URL внутри пути или параметров",
    "E-mail address in URL": "Адрес эл. почты в URL",
    "Host length": "Длина хоста",
    "Host is an IP address": "Хост — IP-адрес",
    "Number of subdomain levels": "Число уровней поддомена",
    "Subdomain length": "Длина поддомена",
    "Registered-domain length": "Длина регистрируемого домена",
    "Hyphens in registered domain": "Дефисы в регистрируемом домене",
    "Digits in registered domain": "Цифры в регистрируемом домене",
    "Entropy of registered domain": "Энтропия регистрируемого домена",
    "Vowel ratio of registered domain": "Доля гласных в регистрируемом домене",
    "Longest consonant run in domain": "Самая длинная цепочка согласных в домене",
    "Public-suffix length": "Длина публичного суффикса",
    "Public-suffix levels": "Уровни публичного суффикса",
    "Shared hosting platform (PSL private)": "Общая хостинг-платформа (частный раздел PSL)",
    "Frequently abused hosting/service": "Часто используемый злоумышленниками сервис",
    "Punycode (IDN) host": "Хост в Punycode (IDN)",
    "Non-ASCII characters in host": "Не-ASCII символы в хосте",
    "Path length": "Длина пути",
    "Path depth": "Глубина пути",
    "Longest path token": "Самый длинный токен пути",
    "Mean path-token length": "Средняя длина токена пути",
    "Path ends with file extension": "Путь заканчивается расширением файла",
    "Script/executable extension": "Расширение скрипта или исполняемого файла",
    "Static-content extension": "Расширение статического контента",
    "'//' inside path": "«//» внутри пути",
    "Query length": "Длина параметров",
    "Number of parameters": "Число параметров",
    "Fragment length": "Длина фрагмента",
    "Path entropy": "Энтропия пути",
    "Long hex token": "Длинный шестнадцатеричный токен",
    "Long base64-like token": "Длинный токен вида base64",
    "Top-level domain": "Домен верхнего уровня",
    "Domain owned by a known brand": "Домен принадлежит известному бренду",
    "Domain is a typo of a brand (typosquatting)": "Домен — опечатка бренда (тайпсквоттинг)",
    "Look-alike characters of a brand (homoglyph)": "Похожие на бренд символы (гомоглиф)",
    "Brand name in subdomain of foreign domain": "Бренд в поддомене чужого домена",
    "Brand name in path of foreign domain": "Бренд в пути чужого домена",
    "Brand name in query of foreign domain": "Бренд в параметрах чужого домена",
    "Number of brand mentions": "Число упоминаний брендов",
    "Brand-Position Incongruence score": "Оценка несоответствия позиции бренда",
    "Lure keywords in host": "Слова-приманки в хосте",
    "Lure keywords in path": "Слова-приманки в пути",
    "Lure keywords in query": "Слова-приманки в параметрах",
    "Deceptive-vocabulary score": "Оценка обманной лексики",
    "Unnaturalness of domain name": "Неестественность имени домена",
    "Peak unnaturalness of domain name": "Пиковая неестественность имени домена",
    "Unnaturalness of subdomain": "Неестественность поддомена",
    "Peak unnaturalness of subdomain": "Пиковая неестественность поддомена",
    "Unnaturalness of path": "Неестественность пути",
    "Peak unnaturalness of path": "Пиковая неестественность пути",
    "Letter/digit alternation in host": "Чередование букв и цифр в хосте",
    "Letter/digit alternation in path": "Чередование букв и цифр в пути",
    "Longest digit run": "Самая длинная цепочка цифр",
    "Random-looking tokens": "Случайные на вид токены",

    # ---------------------------------------------------------------- проверка письма
    "message.lead": "Вставьте текст подозрительного письма, SMS или сообщения из мессенджера. PhishLens найдёт все "
                    "ссылки — включая «обезвреженные» вида <code>hxxps://site[.]com</code> — проверит каждую и "
                    "подсветит их в тексте. Ничего не открывается и никуда не отправляется.",
    "message.placeholder": "Уважаемый клиент!\n\nВаш счёт будет заблокирован в течение 24 часов. Подтвердите личность:\n"
                           "hxxps://kaspi-kz[.]verify-id(dot)top/auth?id=88\n\nСлужба поддержки Kaspi",
    "Check message": "Проверить сообщение",
    "Load example": "Загрузить пример",
    "gauge.message": "наибольший риск<br>среди ссылок",
    "Social-engineering cues in the text": "Признаки социальной инженерии в тексте",
    "message.cues": "Эти слова — лишь контекстная подсказка, вердикт выносит модель по URL. Срочность, угроза "
                    "блокировки и просьба «подтвердить учётную запись» — стандартный приём давления в фишинговых "
                    "сообщениях.",
    "Message with the links highlighted": "Сообщение с подсвеченными ссылками",
    "Links found": "Найденные ссылки",
    "message.demo": "От: Kaspi Bank <no-reply@kaspi-secure.top>\nТема: Доступ к вашему счёту временно ограничен\n\n"
                    "Уважаемый клиент!\n\nМы обнаружили необычную активность в вашем аккаунте. В целях безопасности "
                    "доступ ограничен.\nПодтвердите личность в течение 24 часов, иначе счёт будет заблокирован:\n\n"
                    "hxxps://kaspi-kz[.]verify-id(dot)top/auth?id=88342&email=user%40mail.ru\n\nЕсли вы не "
                    "запрашивали это, зайдите на www.kaspi.kz или позвоните в поддержку.\nПроверить бонусы можно здесь: "
                    "https://halyk-bonus-2026.site/claim\n\nС уважением,\nСлужба поддержки Kaspi",
    "Phishing message": "Фишинговое сообщение",
    "No dangerous links": "Опасных ссылок нет",
    "No links found": "Ссылки не найдены",
    "{n} link(s) and {s} sender domain(s) checked": "Проверено ссылок: {n}, доменов отправителя: {s}",
    "no obvious pressure wording": "явных приёмов давления нет",
    "phishing probability": "вероятность фишинга",
    "#": "№",
    "URL": "URL",
    "Verdict": "Вердикт",
    "Probability": "Вероятность",
    "sender domain of {raw}": "домен отправителя {raw}",
    "explain →": "объяснить →",

    # ---------------------------------------------------------------- список
    "Batch check": "Проверка списка",
    "batch.lead": "Вставьте до {n} адресов (по одному в строке) или загрузите файл <code>.txt</code>/<code>.csv</code> "
                  "(столбец <code>url</code> определяется автоматически). Результаты можно выгрузить в CSV.",
    "batch.large": "Файлы большего размера обрезаются до {n} адресов: эта страница выводит каждый результат в браузере "
                   "и предназначена для интерактивного просмотра. Чтобы проверить целую выборку в сотни тысяч адресов, "
                   "используйте сканер командной строки — он читает файл потоком, печатает сводку и отдельно считает "
                   "адреса на доменах, которые ни разу не встречались при обучении:",
    "Check all": "Проверить все",
    "Upload file…": "Загрузить файл…",
    "Load demo list": "Загрузить демо-список",
    "URLs analysed": "адресов проверено",
    "classified as phishing": "признано фишингом",
    "classified as legitimate": "признано легитимными",
    "ms per URL": "мс на адрес",
    "Filter…": "Фильтр…",
    "All": "Все",
    "Phishing only": "Только фишинг",
    "Legitimate only": "Только легитимные",
    "Download CSV": "Скачать CSV",
    "analysing…": "анализ…",
    "done in {ms} ms": "готово за {ms} мс",
    "Phishing prob.": "Вер. фишинга",
    "Structural": "Структурная",
    "Lexical": "Лексическая",

    # ---------------------------------------------------------------- устойчивость
    "Robustness lab — does the model rely on shortcuts?": "Лаборатория устойчивости — опирается ли модель на артефакты?",
    "robust.lead": "Введите URL. PhishLens построит его <b>контрфактические варианты</b>: тот же адрес с другой схемой "
                   "(<code>http</code>/<code>https</code>), с <code>www.</code> и без, а для «голого» хоста — с "
                   "типовым путём. Ни одно из этих изменений не делает сайт более или менее опасным, поэтому "
                   "корректный детектор должен выдать для всех вариантов один и тот же вердикт.",
    "robust.baseline": "Предложенная модель <b>SSA-CSA</b> сравнивается с обычной <b>базовой моделью</b> (LightGBM на "
                       "классических лексических и сегментных признаках, обучена на PhiUSIIL без CSA).",
    "Test variants": "Проверить варианты",
    "Examples:": "Примеры:",
    "wikipedia article": "статья википедии",
    "kaspi shop": "магазин kaspi",
    "paypal combosquat": "комбосквоттинг paypal",
    "SSA-CSA (proposed): verdict changes across variants?": "SSA-CSA (предложенная): меняется ли вердикт между вариантами?",
    "Baseline without CSA: verdict changes across variants?": "Базовая модель без CSA: меняется ли вердикт между вариантами?",
    "robust.note": "Указана вероятность фишинга; порог решения {t}. Доля таких переворотов по всей тестовой выборке — "
                   "это <b>Counterfactual Flip Rate (CFR)</b>, приведённый на странице «Эксперименты».",
    "Yes — unstable": "Да — неустойчива",
    "No — stable": "Нет — устойчива",
    "Variant": "Вариант",
    "SSA-CSA (proposed)": "SSA-CSA (предложенная)",
    "Baseline (no CSA)": "Базовая (без CSA)",
    "no www": "без www",
    "generic path added": "добавлен типовой путь",
    "login path added": "добавлен путь входа",

    # ---------------------------------------------------------------- история
    "history.lead": "Последние проверки на этом компьютере (хранятся локально в <code>data/history.sqlite3</code>).",
    "checks in total": "проверок всего",
    "phishing verdicts": "вердиктов «фишинг»",
    "legitimate verdicts": "вердиктов «легитимная»",
    "Clear history": "Очистить историю",
    "Time": "Время",
    "Mode": "Режим",
    "mode.single": "один URL",
    "mode.batch": "список",
    "mode.message": "письмо",
    "history.empty": "Проверок пока нет. Попробуйте <a href=\"/\">анализ</a>.",

    # ---------------------------------------------------------------- демо
    "Defence demo — six steps": "Демонстрация к защите — шесть шагов",
    "demo.lead": "Подготовленный сценарий для защиты: каждый шаг показывает одно свойство метода и занимает несколько "
                 "секунд. Нажмите <b>Запустить</b> на карточке — результат появится внутри неё, а «открыть в анализе» "
                 "покажет полное объяснение. Серый текст под заголовком — подсказка докладчику: что говорить, пока "
                 "результат на экране.",
    "Run all steps": "Запустить все шаги",
    "works offline · no link is opened": "работает офлайн · ссылки не открываются",
    "Run": "Запустить",
    "Run again": "Запустить снова",
    "open robustness lab": "открыть лабораторию устойчивости",
    "open in analyzer": "открыть в анализе",
    "structural {s}% · lexical {l}% · {ms} ms": "структурная {s}% · лексическая {l}% · {ms} мс",
    "yes — unstable": "да — неустойчива",
    "no": "нет",
    "demo.s1.t": "1 · Обычная легитимная глубокая ссылка",
    "demo.s1.say": "Начнём с обычного адреса. Модель работает только со строкой URL и выдаёт низкую вероятность. "
                   "Обратите внимание на сегментацию: поддомен <b>en</b>, регистрируемый домен <b>wikipedia.org</b> — "
                   "на этом построен весь метод.",
    "demo.s2.t": "2 · Классическая уловка с поддоменом",
    "demo.s2.say": "Жертва видит в начале «paypal.com» и доверяет ссылке. Public Suffix List показывает, что настоящий "
                   "владелец — <b>support-center.xyz</b>, и срабатывает признак несоответствия позиции бренда: бренд "
                   "стоит вне домена, которому он принадлежит.",
    "demo.s3.t": "3 · Тайпсквоттинг местного банка",
    "demo.s3.say": "Один символ отличия от kaspi.kz. Группа BPI измеряет расстояние редактирования до списка часто "
                   "подделываемых брендов, включая казахстанские, поэтому домен, «почти» совпадающий с брендом, "
                   "помечается.",
    "demo.s4.t": "4 · Атака гомоглифами (IDN)",
    "demo.s4.say": "В браузере этот домен выглядит точно как paypal.com — но в нём кириллическая буква. PhishLens "
                   "декодирует punycode, сводит похожие символы к ASCII и распознаёт подделываемый бренд.",
    "demo.s5.t": "5 · Фишинг на бесплатной хостинг-платформе",
    "demo.s5.say": "Здесь нет никакой опечатки: злоумышленник просто зарегистрировал поддомен на легитимной платформе. "
                   "Частный раздел Public Suffix List показывает, что под его контролем часть "
                   "<b>microsoft-365-authentication</b>, а остальное делают модель естественности и слова-приманки.",
    "demo.s6.t": "6 · Научная новизна: устойчивость к артефактам",
    "demo.s6.say": "Ключевой эксперимент. Тот же URL с http вместо https, с www и без — ничто из этого не делает сайт "
                   "опасным. Базовая модель, обученная на открытом датасете обычным способом, меняет вердикт; модель, "
                   "обученная с контрфактической структурной аугментацией, — нет. Именно это измеряет метрика "
                   "Counterfactual Flip Rate.",
    "demo.robust.note": "Меняется ли вердикт между вариантами одного адреса: базовая модель — {b}, предложенная — {p}.",
    "demo.robust.disagree": "Модели ещё и расходятся: обычная базовая модель считает эту легитимную страницу фишингом.",
    "demo.robust.stats": "На всей тестовой выборке PhiUSIIL базовая модель меняет решение для 70 % адресов при смене "
                         "одной только схемы и для 69 % — при удалении префикса <code>www.</code>; у SSA-CSA эти доли "
                         "0,3 % и 1,7 %.",

    # ---------------------------------------------------------------- метод
    "The SSA-CSA method": "Метод SSA-CSA",
    "method.lead": "<b>S</b>egment-wise <b>S</b>tructural <b>A</b>nalysis with <b>C</b>ounterfactual <b>S</b>tructural "
                   "<b>A</b>ugmentation — сегментный структурный анализ с контрфактической структурной аугментацией. "
                   "Метод обнаружения фишинга, использующий только текст URL: без загрузки страницы, без DNS/WHOIS и "
                   "без сторонних чёрных списков, поэтому он работает офлайн, примерно за миллисекунду и <i>до</i> "
                   "того, как жертва откроет ссылку.",
    "Pipeline": "Конвейер обработки",
    "raw string": "исходная строка",
    "Canonicalisation": "Канонизация",
    "+ PSL segmentation": "+ сегментация по PSL",
    "View A · Structural (SSA)": "Представление A · структурное (SSA)",
    "G1 global lexical (25)": "G1 глобальные лексические (25)",
    "G2 segment structure (32)": "G2 структура сегментов (32)",
    "G3 Brand-Position Incongruence (13) ★": "G3 несоответствие позиции бренда (13) ★",
    "G4 Segment Naturalness + skeleton (10) ★": "G4 естественность сегментов + скелет (10) ★",
    "View B · Lexical": "Представление B · лексическое",
    "character 3–5-grams, hashing (2²⁰)": "символьные 3–5-граммы, хэширование (2²⁰)",
    "→ logistic regression": "→ логистическая регрессия",
    "Stacking meta-learner": "Мета-модель (стекинг)",
    "LR over the two logits,": "ЛР над двумя логитами,",
    "fitted on out-of-fold": "обучена на внефолдовых",
    "predictions": "предсказаниях",
    "Decision + explanation": "Решение + объяснение",
    "probability, risk level,": "вероятность, уровень риска,",
    "SHAP contributions,": "вклады SHAP,",
    "character evidence map": "карта вклада символов",
    "CSA ★ (training only)": "CSA ★ (только обучение)",
    "counterfactual twins": "контрфактические двойники",
    "components proposed in this work.": "компоненты, предложенные в этой работе.",
    "Scientific novelty": "Научная новизна",
    "new": "новое",
    "Brand-Position Incongruence (BPI)": "Несоответствие позиции бренда (BPI)",
    "method.bpi.body": "Большая часть фишинга по URL — это имитация бренда. Название бренда <i>согласовано</i>, только "
                       "если стоит в регистрируемом домене, которым бренд действительно владеет (определяется по Public "
                       "Suffix List, включая частный раздел общих платформ). BPI измеряет, <b>где</b> стоит бренд "
                       "относительно настоящего владельца адреса: комбосквоттинг (<code>paypal-secure.com</code>), "
                       "тайпсквоттинг (<code>kaspl.kz</code>, расстояние редактирования 1), гомоглифы "
                       "(<code>paypa1.com</code>, кириллическое <code>раураl</code>), бренд в поддомене "
                       "(<code>paypal.com.evil.xyz</code>), в пути или параметрах чужого домена. Взвешенная оценка:",
    "Segment Naturalness Model (SNM)": "Модель естественности сегментов (SNM)",
    "method.snm.body1": "Две марковские модели символьных триграмм обучаются <b>только на легитимных URL</b> — одна для "
                        "меток хоста, другая для пути и параметров. Каждый сегмент нового адреса получает среднюю "
                        "«неожиданность» (отрицательное лог-правдоподобие на символ) и пиковую — в скользящем окне из "
                        "6 символов:",
    "method.snm.body2": "Машинно сгенерированные поддомены фишинг-китов (<code>caseid1008934573489.firebaseapp.com</code>) "
                        "и случайные токены получают высокую оценку, естественные слова — низкую. Модель применяется с "
                        "<b>кросс-фиттингом</b>: каждый обучающий URL оценивается моделью, которая его не видела, что "
                        "исключает утечку метки.",
    "Counterfactual Structural Augmentation (CSA)": "Контрфактическая структурная аугментация (CSA)",
    "method.csa.body": "Мы показываем, что открытые датасеты содержат <b>артефакты-подсказки</b>: в PhiUSIIL каждая "
                       "легитимная ссылка — это главная страница с HTTPS и <code>www.</code>, поэтому классификатор "
                       "выучивает правило «есть путь — значит фишинг» и получает ≈99,7 % точности на своём датасете, "
                       "помечая при этом почти любую настоящую легитимную ссылку. CSA заменяет каждый обучающий URL двумя "
                       "<i>контрфактическими копиями</i>, сохраняющими метку, в которых случайно и независимо от метки "
                       "переопределяются только непричинные атрибуты: схема (http/https), префикс <code>www.</code> и — "
                       "для «голого» хоста — реалистичный типовой путь (с вероятностью 0,5). В расширенной выборке эти "
                       "атрибуты статистически независимы от метки, и модель вынуждена опираться на причинные признаки "
                       "(домен, позиция бренда, случайность, лексика-приманка). Та же процедура без изменений снижает "
                       "долю переворотов у символьной нейросети с 37 % до 5 % (эксперимент E11), то есть она не привязана "
                       "к этим признакам.",
    "Counterfactual Flip Rate (CFR) — a robustness metric": "Counterfactual Flip Rate (CFR) — метрика устойчивости",
    "method.cfr.body": "Точность на тестовой выборке из того же смещённого корпуса не может выявить обучение на "
                       "артефактах. Поэтому каждая модель проверяется на контрфактических двойниках тестовых URL (смена "
                       "схемы, добавление или удаление <code>www.</code>, типовой путь для «голого» хоста — из "
                       "<b>отложенного словаря, не использованного при аугментации</b>, чтобы тест нельзя было пройти "
                       "запоминанием шаблонов), и сообщается доля перевернувшихся решений:",
    "lower is better, 0 = fully invariant": "чем меньше, тем лучше; 0 — полная инвариантность",
    "Two-view stacking with explanation": "Стекинг двух представлений с объяснением",
    "method.stack.body": "Структурное представление (80 интерпретируемых признаков, LightGBM) и лексическое "
                         "(хэшированные символьные n-граммы, логистическая регрессия) ошибаются по-разному; их объединяет "
                         "логистическая мета-модель, обученная на внефолдовых предсказаниях (текущие веса: структурное "
                         "<b>{s}</b>, лексическое <b>{l}</b>). Каждое решение объясняется точными вкладами TreeSHAP и "
                         "посимвольной картой.",
    "method.reputation": "<b>Необязательный слой репутации (только эксплуатация).</b> Модель, работающая только по URL, "
                         "наследует состав своих обучающих фидов, поэтому несколько очень популярных легитимных страниц "
                         "могут получить высокую оценку. Поэтому веб-приложение может применять белый список устоявшихся "
                         "доменов (50 000 первых доменов рейтинга и региональные домены .kz, .uz, .by, .ua, .pl и .ru из "
                         "первых 200 000). Адрес считается доверенным, только если его хост встречается в фишинговых фидах "
                         "менее трёх раз (поэтому <code>docs.google.com</code>, <code>sites.google.com</code> и подобные "
                         "никогда не доверяются) и в нём нет «@» и вложенного URL. Слой никогда не повышает оценку; "
                         "вероятность модели всегда показывается, а все метрики машинного обучения приводятся без этого "
                         "слоя (строка «R» — отдельно).",
    "Feature catalogue ({n} features)": "Каталог признаков ({n})",
    "G1 · Global lexical": "G1 · Глобальные лексические",
    "G2 · Segment structure": "G2 · Структура сегментов",
    "G3 · Brand-Position Incongruence ★": "G3 · Несоответствие позиции бренда ★",
    "G4 · Segment naturalness & skeleton ★": "G4 · Естественность сегментов и скелет ★",

    # ---------------------------------------------------------------- эксперименты
    "Experimental evaluation": "Экспериментальная оценка",
    "research.lead": "Шесть открытых источников данных (2016–2026) объединены в один корпус. Каждое разбиение "
                     "<b>сгруппировано по регистрируемому домену</b>: ни один домен из обучения не встречается в тесте. "
                     "Помимо обычных метрик, каждая модель проверяется на контрфактических двойниках тестовых адресов; "
                     "<b>Counterfactual Flip Rate (CFR)</b> измеряет зависимость от непричинных артефактов.",
    "No results yet — run": "Результатов пока нет — запустите",
    "accuracy (E3, deployed model)": "точность (E3, рабочая модель)",
    "false-positive rate": "доля ложных срабатываний",
    "counterfactual flip rate": "доля контрфактических переворотов",
    "Data": "Данные",
    "Source": "Источник",
    "Class": "Класс",
    "Train": "Обучение",
    "Test": "Тест",
    "Total": "Всего",
    "Legitimate deep links (DMOZ-based corpus)": "Легитимные глубокие ссылки (корпус на основе DMOZ)",
    "Top-200k domains and regional zones, home pages": "Топ-200 тыс. доменов и региональные зоны, главные страницы",
    "Corpus composition after de-duplication and per-domain caps.":
        "Состав корпуса после удаления дубликатов и ограничений на домен.",
    "Model": "Модель",
    "Accuracy": "Точность",
    "Precision": "Прецизионность",
    "Recall": "Полнота",
    "Counterfactual Flip Rate, all interventions": "Counterfactual Flip Rate, все вмешательства",
    "research.table_note": "Тестовая выборка: {n} адресов ({p} % фишинга). Значения в %, кроме ROC-AUC. B — базовые "
                           "модели, P — предложенная, A — абляции предложенного метода, R — предложенная модель + "
                           "необязательный слой репутации (вариант эксплуатации, не часть метода машинного обучения).",
    "E1 · In-distribution test on PhiUSIIL": "E1 · Тест на PhiUSIIL в пределах распределения",
    "research.e1": "Обучение и тест на PhiUSIIL (домены не пересекаются). Все обычные модели получают ≈99,7 % — но за "
                   "счёт артефакта датасета: каждая легитимная ссылка PhiUSIIL — главная страница с HTTPS и "
                   "<code>www.</code>. Смена одной только схемы переворачивает ≈70 % их решений, удаление "
                   "<code>www.</code> — ≈69 %; точность на контрфактических двойниках падает до ≈43 %, то есть ниже "
                   "случайной. SSA-CSA не может использовать эти подсказки: её честная точность на PhiUSIIL — 90,6 %, а "
                   "CFR<sub>scheme</sub> / CFR<sub>www</sub> снижаются до 0,3 % / 1,7 %. Остаточный "
                   "CFR<sub>path</sub> показывает предел одной аугментации — в PhiUSIIL нет ни одной легитимной ссылки "
                   "с путём. Этот пробел закрывает объединённый корпус (E3, E4).",
    "E1: accuracy on original URLs vs. on their counterfactual twins.":
        "E1: точность на исходных адресах и на их контрфактических двойниках.",
    "Accuracy against Counterfactual Flip Rate (E1 and E3). Ideal = top-left.":
        "Точность против Counterfactual Flip Rate (E1 и E3). Идеал — вверху слева.",
    "research.importance": "Без CSA модель определяется признаками <code>is_https</code> и префиксом <code>www</code>. "
                           "С CSA важность смещается к естественности домена, хостинг-платформе, TLD и позиции бренда.",
    "E2 · Cross-dataset generalisation (train PhiUSIIL → test four other sources)":
        "E2 · Перенос между датасетами (обучение на PhiUSIIL → тест на четырёх других источниках)",
    "research.e2": "Стресс-тест: в PhiUSIIL нет легитимных ссылок с путём, а внешние легитимные источники состоят из "
                   "глубоких ссылок. Ни одна модель, обученная только на PhiUSIIL, не обобщается (высокий FPR) — "
                   "одного открытого датасета недостаточно, что и мотивирует объединённый корпус в E3/E4. У SSA-CSA "
                   "наибольший ROC-AUC среди структурных моделей.",
    "E3 · Unified corpus (deployed model)": "E3 · Объединённый корпус (рабочая модель)",
    "research.e3": "Обучение на всех шести источниках, тест на отложенных доменах всех источников. Именно эта модель "
                   "работает в «Анализе». Модель без CSA (A1) на 2,6 пункта точнее <i>на этом тестовом распределении</i> "
                   "— потому что тест наследует тот же артефакт, что и обучение, — но 42,5 % её решений переворачиваются "
                   "при чисто косметическом изменении адреса (CFR 7,7 % у SSA-CSA), а на невидимых источниках (E4), при "
                   "сдвиге распределения (E2) и при временном сдвиге (E5) предложенная модель впереди.",
    "E4 · Generalisation to unseen sources": "E4 · Обобщение на невидимые источники",
    "research.e4": "Легитимные ссылки ISCX-URL-2016 и PhishTank-2020 полностью исключены из обучения и используются только "
                   "для теста.",
    "Brand-impersonation subset (E3)": "Подмножество имитации брендов (E3)",
    "research.brand": "{n} тестовых адресов упоминают или имитируют бренд на домене, который ему не принадлежит ({p} % "
                      "фишинга). Именно здесь важнее всего группа признаков BPI.",
    "ROC curves of baselines and the proposed model in all four experiments.":
        "ROC-кривые базовых моделей и предложенной модели во всех четырёх экспериментах.",
    "Ablation study: removing any component lowers F1 or raises CFR.":
        "Абляция: удаление любого компонента снижает F1 или повышает CFR.",
    "E3 accuracy per data source.": "Точность E3 по источникам данных.",
    "E5 · Temporal validation": "E5 · Временная валидация",
    "research.e5": "Весь фишинг 2026 года исключён из обучения: модель видит только старые кампании и проверяется на "
                   "новых. Предложенный метод сохраняет полноту 87,4 % против 74,8 % у базовой модели, что задаёт "
                   "практический период переобучения — один-два квартала.",
    "B4 baseline, past data only": "Базовая B4, только прошлые данные",
    "SSA-CSA, past data only": "SSA-CSA, только прошлые данные",
    "SSA-CSA, current data seen": "SSA-CSA, текущие данные видны",
    "E6 · Statistical significance": "E6 · Статистическая значимость",
    "research.e6": "Бутстрэп-интервалы 95 % (1000 повторных выборок) и тесты Макнемара на тестовой выборке E3. "
                   "Преимущество базовой модели в 0,21 пункта точности статистически значимо — и оплачено долей "
                   "переворотов, в шесть раз большей.",
    "95 % interval": "Интервал 95 %",
    "McNemar test": "Тест Макнемара",
    "E7 · Calibration and operating points": "E7 · Калибровка и рабочие точки",
    "research.e7": "Вероятности хорошо откалиброваны без какой-либо постобработки: мера Брайера {b}, ожидаемая ошибка "
                   "калибровки {e}. Рабочие точки для меньшей доли ложных срабатываний выбраны на валидационных доменах.",
    "Threshold": "Порог",
    "E8 · Number of counterfactual draws": "E8 · Число контрфактических копий",
    "research.e8": "Сколько контрфактических копий нужно на один обучающий адрес? Уже одна устраняет зависимость от "
                   "непричинных атрибутов (CFR 40 % → 7,5 %); большее число не меняет ни качество, ни устойчивость.",
    "E9 · Robustness to evasion": "E9 · Устойчивость к уклонению",
    "research.e9": "Семь сохраняющих метку преобразований применены к 40 000 фишинговых адресов. Бесплатные для "
                   "атакующего действия (схема, www, путь) меняют полноту SSA-CSA меньше чем на пункт; базовая модель "
                   "теряет 6,5 пункта от одного перехода на HTTPS. Для уклонения нужно одновременно отказаться от "
                   "имитации бренда, слов-приманок и дешёвых доменов.",
    "E10 · Error analysis": "E10 · Анализ ошибок",
    "research.e10": "300 ложных срабатываний и 300 пропусков классифицированы по причинам. 95 % пропусков — «голые» "
                    "хосты с обычными именами без брендов: это принципиальная граница анализа только по URL.",
    "E11 · Deep-learning baseline": "E11 · Нейросетевая базовая модель",
    "research.e11": "Символьная свёрточная сеть в духе URLNet, обученная сквозным образом на том же разбиении. Без "
                    "аугментации это самая точная модель исследования, но при тех же вмешательствах она переворачивает "
                    "37 % своих решений: обучение представления не избавляет от артефакта. Та же процедура CSA без "
                    "изменений снижает долю переворотов до 5 %.",
    "E12 · Hybrid with the augmented network": "E12 · Гибрид с аугментированной нейросетью",
    "research.e12": "Аугментированная нейросеть добавлена третьим представлением к структурному и n-граммному. Веса "
                    "смешивания подобраны на одной половине тестовой выборки ({a} адресов), а все модели оцениваются на "
                    "другой, непересекающейся по доменам половине ({b} адресов). Гибрид с нейросетью, обученной "
                    "<i>без</i> CSA, показывает вклад аугментации в третье представление.",
    "E13 · External validation on a fresh feed": "E13 · Внешняя проверка на свежем фиде",
    "research.e13": "Фишинг, собранный после обучения: {src}, загружен {date}. Из {u} уникальных адресов {seen} лежат на "
                    "доменах, уже встречавшихся в обучении, и исключены; оставшиеся {n} адресов — действительно новые. "
                    "Фид только из фишинга измеряет обнаружение; ложные срабатывания измерены в E3–E7.",
    "Detected": "Обнаружено",
    "Results generated": "Результаты получены",

    # ---------------------------------------------------------------- интеграция
    "integrate.lead": "Метод доступен другим программам через небольшой REST API, а в браузере — через расширение, "
                      "которое этим API пользуется. Оба работают целиком на этом компьютере: сервер слушает только "
                      "локальный интерфейс, а детектор сам не выполняет ни одного внешнего запроса.",
    "Browser extension": "Расширение для браузера",
    "integrate.ext": "Отмечает опасные ссылки прямо на странице ещё до клика и показывает подозрительные в окне на "
                     "панели. Обращается только к этому серверу и больше никуда.",
    "Download the extension": "Скачать расширение",
    "integrate.step1": "Распакуйте архив в папку, которую не будете удалять.",
    "integrate.step2": "Откройте <code>chrome://extensions</code> и включите <b>Режим разработчика</b>.",
    "integrate.step3": "Нажмите <b>Загрузить распакованное расширение</b> и выберите эту папку.",
    "integrate.step4": "Держите это приложение запущенным — расширение проверяет ссылки через него.",
    "integrate.browsers": "Работает в Chrome, Edge, Opera и других браузерах на Chromium. В Firefox те же файлы "
                          "загружаются через <code>about:debugging</code> как временное дополнение.",
    "integrate.api": "Версия 1, без состояния, JSON на входе и выходе. Машиночитаемое описание — "
                     "<a href=\"/api/v1/openapi.json\">/api/v1/openapi.json</a>. API всегда отвечает на английском, "
                     "независимо от языка интерфейса, чтобы интеграции от него не зависели.",
    "Endpoint": "Метод API",
    "Purpose": "Назначение",
    "Liveness, model identity, feature count": "Проверка работы, идентификация модели, число признаков",
    "Classify one or many URLs (up to 1000 per call)": "Классификация одного или многих URL (до 1000 за запрос)",
    "One URL with segments, findings and feature contributions": "Один URL с сегментами, находками и вкладами признаков",
    "Find the URLs inside a message text and classify each": "Найти URL в тексте сообщения и проверить каждый",
    "Classify a batch": "Проверить список",
    "From Python": "Из Python",
    "Check the body of a message": "Проверить текст сообщения",
    "integrate.defang": "Распознаются «обезвреженные» формы вроде <code>hxxp://</code> и <code>[.]</code> — поэтому "
                        "метод можно применять прямо к письмам из карантина.",
    "Where this fits": "Где это применяется",
    "integrate.fits": "Около миллисекунды на адрес и никакого сетевого доступа — API рассчитан на место, где ссылка "
                      "появляется впервые: фильтр почтового шлюза до доставки, расширение браузера до клика или шаг "
                      "обогащения в SIEM. Каждый вердикт сопровождается откалиброванной вероятностью, поэтому "
                      "организация может выбрать свою рабочую точку — в диссертации приведены порог 0,653 для доли "
                      "ложных срабатываний 1,2 % и 0,814 для 0,6 %.",

    # ---------------------------------------------------------------- отметки пользователя
    'Added': 'Добавлен',
    'Domain': 'Домен',
    'Example': 'Пример ссылки',
    'Marked from': 'Где отмечен',
    'Remove': 'Убрать',
    'Marked as not phishing by you': 'Вы отметили как не фишинг',
    'Reports collected for retraining: {a} false alarms, {b} missed phishing.': 'Собрано отметок для переобучения: ложных тревог - {a}, пропущенного фишинга - {b}.',
    'Saved as a report, but this address cannot be trusted as a whole: {why}': 'Отметка сохранена, но этому адресу нельзя доверять целиком: {why}',
    'Sites you trust': 'Сайты, которым вы доверяете',
    'Stop trusting {d}': 'Больше не доверять {d}',
    'The mark was removed.': 'Отметка снята.',
    'This is not phishing': 'Это не фишинг',
    'history.trusted.lead': 'Домены, которые вы отметили кнопкой <b>Это не фишинг</b> в анализе или в расширении браузера. Их ссылки больше не помечаются; вероятность модели по-прежнему считается и показывается. Каждая отметка также записывается вместе с оценкой модели в этот момент - это размеченный материал для следующего переобучения.',
    'history.trusted.empty': 'Пока пусто. Нажмите <b>Это не фишинг</b> у фишингового вердикта в <a href="/">анализе</a> или на метке расширения браузера.',
    'source.web': 'веб-интерфейс',
    'source.extension': 'расширение браузера',
    'source.api': 'API',
    '{d} is now trusted: its links will not be flagged.': '{d} теперь в доверенных: его ссылки не будут помечаться.',
    'Trusted by you': 'Доверен вами',
    "You marked {d} as not phishing on {ts}. Its links are no longer flagged; the model's probability is still shown. The mark can be removed on the History page.": 'Вы отметили {d} как не фишинг ({ts}). Его ссылки больше не помечаются; вероятность модели по-прежнему показывается. Снять отметку можно на странице «История».',
    'ML verdict "phishing" ({p}) overridden by your "not phishing" mark': 'вердикт модели «фишинг» ({p}) отменён вашей отметкой «Это не фишинг»',
    # ---------------------------------------------------------------- QR-коды
    'QR code': 'QR-код',
    'QR code check': 'Проверка QR-кода',
    '2FA setup code': 'Код настройки 2FA',
    'Bank payment link': 'Ссылка на оплату в банке',
    'Choose a file': 'Выбрать файл',
    'Contents': 'Содержимое',
    'Dangerous content found': 'Найдено опасное содержимое',
    'Drop an image here, paste it with Ctrl+V, or': 'Перетащите сюда картинку, вставьте её через Ctrl+V или',
    'Free Wi-Fi': 'Бесплатный Wi-Fi',
    'Network': 'Сеть',
    'No QR code found in this image. Try a sharper or closer photo.': 'На изображении не найден QR-код. Попробуйте более чёткое или крупное фото.',
    'No dangerous content found': 'Опасного содержимого не найдено',
    'No links inside this code.': 'Ссылок в этом коде нет.',
    'Parking payment poster': 'Плакат «Оплата парковки»',
    'Point the camera at a QR code…': 'Наведите камеру на QR-код…',
    'QR code {i}': 'QR-код {i}',
    'QR decoding is not installed: run pip install zxing-cpp': 'Не установлен модуль распознавания QR: выполните pip install zxing-cpp',
    'Reading the image…': 'Читаю изображение…',
    'Security': 'Защита',
    'Short link': 'Короткая ссылка',
    'Stop the camera': 'Выключить камеру',
    'The camera is not available: {e}': 'Камера недоступна: {e}',
    'Try a sample:': 'Примеры:',
    'Use the camera': 'Камера',
    'open in analyzer →': 'подробнее в анализе →',
    '{n} QR code(s) found · {d} dangerous · {ms} ms': 'Найдено QR-кодов: {n} · опасных: {d} · {ms} мс',
    'Upload or paste an image with a QR code.': 'Загрузите или вставьте изображение с QR-кодом.',
    'This file could not be read as an image.': 'Этот файл не удалось прочитать как изображение.',
    'qr.lead': 'Квишинг прячет фишинговую ссылку в картинку: наклейка на паркомате, плакат «оплатите здесь», письмо вообще без кликабельных ссылок. Загрузите фото или скриншот, вставьте его через Ctrl+V или наведите камеру на код: каждый QR-код на изображении расшифровывается <b>на этом компьютере</b>, а каждая ссылка в нём оценивается той же моделью SSA-CSA. Ничего не открывается и никуда не отправляется.',
    'qr.kind.url': 'Ссылка',
    'qr.kind.wifi': 'Сеть Wi-Fi',
    'qr.kind.otpauth': 'Секрет двухфакторной аутентификации',
    'qr.kind.crypto': 'Платёж в криптовалюте',
    'qr.kind.email': 'Адрес e-mail',
    'qr.kind.phone': 'Звонок',
    'qr.kind.sms': 'SMS-сообщение',
    'qr.kind.contact': 'Визитка (контакт)',
    'qr.kind.geo': 'Местоположение',
    'qr.kind.text': 'Текст',
    'qr.note.shortener': 'Короткая ссылка: настоящий адрес скрыт, пока вы её не откроете. Настоящие QR-коды оплаты и парковки редко используют сокращатели.',
    'qr.note.not_https': 'Ссылка без шифрования (http://): всё, что вы введёте на этой странице, можно перехватить.',
    'qr.note.wifi': 'Сканирование подключит вас к сети Wi-Fi, выбранной тем, кто напечатал код; её владелец видит и может подменять ваш трафик.',
    'qr.note.wifi_open': 'У сети нет пароля: любой поблизости может создать сеть с таким же именем.',
    'qr.note.otpauth': 'Этот код добавляет секрет входа в приложение-аутентификатор. Ни банк, ни сервис не просят сканировать такой код из сообщения или с плаката: его автор будет получать ваши коды подтверждения.',
    'qr.note.crypto': 'Запрос платежа в криптовалюте: такой платёж нельзя отменить или оспорить.',
    'qr.note.sms': 'Сканирование подготовит SMS; проверьте номер: платные номера списывают деньги за каждое сообщение.',
    'qr.note.tel': 'Сканирование подготовит звонок; проверьте номер перед вызовом.',
    # ---------------------------------------------------------------- письмо целиком
    'Archive attachment': 'Вложение-архив',
    'Attachments': 'Вложения',
    'Authentication': 'Проверка отправителя',
    "Brand in the sender's name": 'Бренд в имени отправителя',
    'Crypto payment in a QR code': 'Криптоплатёж в QR-коде',
    'Date': 'Дата',
    'Different bounce address': 'Другой адрес возврата',
    'Disguised file name': 'Замаскированное имя файла',
    'Document with macros': 'Документ с макросами',
    'Double file extension': 'Двойное расширение',
    'Drop a saved e-mail (.eml) here or': 'Перетащите сюда сохранённое письмо (.eml) или',
    'Executable attachment': 'Исполняемое вложение',
    'From': 'От кого',
    'Legitimate e-mail': 'Обычное письмо',
    'Link text hides the real address': 'Текст ссылки скрывает настоящий адрес',
    'Links in the message': 'Ссылки в письме',
    'Links look legitimate': 'Ссылки выглядят легитимными',
    'Mail servers on the way': 'Почтовых серверов по пути',
    'Message text': 'Текст сообщения',
    'No attachments.': 'Вложений нет.',
    'No authentication results': 'Нет результатов проверки отправителя',
    'Phishing e-mail': 'Фишинговое письмо',
    'Phishing link in a QR code': 'Фишинговая ссылка в QR-коде',
    'Phishing links': 'Фишинговые ссылки',
    'Pressure wording': 'Давление и срочность',
    'Reading the message…': 'Читаю письмо…',
    'Real address': 'Настоящий адрес',
    'Remote images': 'Внешние картинки',
    'Replies go elsewhere': 'Ответы уйдут на другой адрес',
    'Reply-To': 'Ответ на',
    'Return-Path': 'Адрес возврата',
    'Sender and delivery': 'Отправитель и доставка',
    'Sender authenticated': 'Отправитель подтверждён',
    'Sender authentication failed': 'Проверка отправителя не пройдена',
    'Shown as': 'Показано как',
    'Subject': 'Тема',
    'Suspicious links': 'Подозрительные ссылки',
    'Suspicious sender domain': 'Подозрительный домен отправителя',
    'Two-factor secret in a QR code': 'Секрет 2FA в QR-коде',
    'Web page as an attachment': 'Веб-страница во вложении',
    'Whole e-mail (.eml file)': 'Письмо целиком (файл .eml)',
    '{l} link(s) · {a} attachment(s) · {q} QR code(s) · {ms} ms': 'ссылок: {l} · вложений: {a} · QR-кодов: {q} · {ms} мс',
    'none': 'нет',
    'Where': 'Где',
    'link': 'ссылка',
    'text': 'текст',
    'form': 'форма',
    'attachment': 'вложение',
    'form in attachment': 'форма во вложении',
    'Choose a saved e-mail file (.eml).': 'Выберите файл сохранённого письма (.eml).',
    'This file is not a readable e-mail. Save the message as .eml and try again.': 'Это не похоже на письмо. Сохраните письмо в формате .eml и попробуйте снова.',
    'eml.howto': 'Gmail: откройте письмо → ⋮ → <b>Скачать сообщение</b>. Outlook: <b>Файл → Сохранить как</b> (формат .msg не поддерживается; выберите .eml, если он есть, или перетащите письмо из нового Outlook). Thunderbird и Apple Mail: <b>Сохранить как</b> или перетащите письмо на рабочий стол. Файл анализируется на этом компьютере и не сохраняется.',
    'eml.overall.dangerous': 'Опасное письмо',
    'eml.overall.suspicious': 'Подозрительное письмо',
    'eml.overall.clean': 'Признаков фишинга не найдено',
    'eml.f.sender_domain_phishing': 'Сам домен отправителя {domain} модель оценивает как фишинговый ({p}%).',
    'eml.f.display_name_brand': 'Отправитель называет себя {name}, но адрес находится на домене {domain}, который не принадлежит бренду {brand}.',
    'eml.f.reply_to_differs': 'Ответ на это письмо уйдёт на {reply}, а не на домен отправителя {sender}.',
    'eml.f.return_path_differs': 'Недоставленные письма возвращаются на {rp} - другой домен, чем у отправителя {sender} (обычно для сервисов рассылок, в остальных случаях подозрительно).',
    'eml.f.auth_fail': 'Сервер-получатель зафиксировал проваленную проверку: {checks}. Адрес отправителя, вероятно, подделан.',
    'eml.f.auth_missing': 'В письме нет результатов SPF/DKIM/DMARC (так бывает при сохранении из некоторых программ); подтвердить отправителя нельзя.',
    'eml.f.auth_pass': 'SPF, DKIM и DMARC пройдены: письмо действительно отправлено с домена отправителя (о честности самого домена это ничего не говорит).',
    'eml.f.link_mismatch': 'Ссылка показывает {shown}, а ведёт на {real}.',
    'eml.f.phishing_links': '{n} из {total} ссылок - фишинг с высоким риском.',
    'eml.f.elevated_links': '{n} из {total} ссылок - с повышенным риском.',
    'eml.f.links_ok': 'Все ссылки ({total}) оценены как легитимные.',
    'eml.f.qr_phishing': 'Картинка в письме ({image}) содержит QR-код с фишинговой ссылкой.',
    'eml.f.qr_otpauth': 'Картинка в письме ({image}) содержит секрет двухфакторной аутентификации: ни один сервис не просит сканировать его из письма.',
    'eml.f.qr_crypto': 'Картинка в письме ({image}) содержит запрос платежа в криптовалюте.',
    'eml.f.att_executable': '{name} - программа или скрипт: при открытии на компьютере запустится код.',
    'eml.f.att_macro': '{name} - документ Office с макросами.',
    'eml.f.att_html': '{name} - веб-страница: вложенные страницы часто используют, чтобы подсунуть поддельную форму входа.',
    'eml.f.att_archive': '{name} - архив: его содержимое нельзя проверить без распаковки.',
    'eml.f.att_double_ext': 'У файла {name} двойное расширение: привычное первое скрывает настоящий тип файла.',
    'eml.f.att_rtlo': 'В имени {name} есть скрытый символ смены направления текста, маскирующий настоящее расширение.',
    'eml.f.pressure': 'Слова давления и срочности: {words}.',
    'eml.f.remote_images': 'Внешних картинок: {n}. Открытие письма в почтовой программе может сообщить отправителю, что вы его прочитали.',
    'picture in the message body': 'картинка в тексте письма',
    'mode.qr': 'QR-код',
    'mode.eml': 'файл письма',
    'mode.qr-api': 'QR-код (API)',
    'mode.eml-api': 'файл письма (API)',
    'history.charts.lead': 'Построено по проверкам, сохранённым на этом компьютере. Наведите на столбец, чтобы увидеть точные числа.',
    'Checks per day': 'Проверки по дням',
    'Last {n} days': 'Последние {n} дней',
    'By mode': 'По режимам',
    'Most impersonated brands': 'Чаще всего подделываемые бренды',
    'Phishing domains seen most often': 'Самые частые фишинговые домены',
    'Count': 'Сколько раз',
    'Last seen': 'Последний раз',
    'No phishing found yet.': 'Фишинга пока не найдено.',
    'No brand impersonation found yet.': 'Подделок брендов пока не найдено.',
    'Show as a table': 'Показать таблицей',
    'unique phishing URLs': 'уникальных фишинговых URL',
    'sites you trust': 'доверенных вами сайтов',
    'Statistics': 'Статистика',
    'Day': 'День',
    'Brand': 'Бренд',
    'Total': 'Всего',
    'No checks in this period.': 'За этот период проверок нет.',
    '7 days': '7 дней',
    '30 days': '30 дней',
    '90 days': '90 дней',
    # ---------------------------------------------------------------- model page
    'model.lead': 'Детектор - это модель машинного обучения: LightGBM на 80 структурных признаках и логистическая регрессия на символьных n-граммах, объединённые мета-моделью. Фишинг меняется каждую неделю, поэтому модель можно <b>дообучить на свежем фишинге</b> из датированного фида. Каждый дообученный кандидат сравнивается с действующей моделью на фишинге, которого он не видел, и на легитимных ссылках, и заменяет её, только если не хуже. Обучение идёт на этом компьютере, ничего никуда не отправляется.',
    'Active model': 'Действующая модель',
    'Trained': 'Обучена',
    'Training URLs (before augmentation)': 'URL в обучении (до аугментации)',
    'Phishing data up to': 'Фишинг в данных до',
    'model.pinned': 'Модель задана переменной окружения PHISHLENS_MODEL, поэтому дообучение с этой страницы отключено.',
    'Fresh phishing feed': 'Фид свежего фишинга',
    'model.feed.lead': 'Фишинговые URL с датой, когда их впервые увидели: история открытого фида OpenPhish (публикуется дважды в день с октября 2024 года) и файлы, которые вы положите в <code>data/fresh/</code>. Для обновления нужен интернет; история загружается через git, если он установлен, иначе добавляются текущие 300 адресов.',
    'dated URLs in the store': 'датированных URL в хранилище',
    'newest entry (UTC)': 'самая свежая запись (UTC)',
    'Update the feed': 'Обновить фид',
    'Retrain on fresh phishing': 'Дообучение на свежем фишинге',
    'model.train.lead': 'Добавляет в корпус фишинг за последние 12 месяцев (кроме последних 10 дней), не больше двух URL на домен, обучает кандидата тем же кодом и с той же конфигурацией и проверяет его на фишинге последних 7 дней, который в обучение не попал. Занимает около получаса; анализ ссылок в это время работает.',
    'Start retraining': 'Запустить дообучение',
    'Return to {m}': 'Вернуться к {m}',
    'Progress': 'Ход выполнения',
    'Last retraining': 'Последнее дообучение',
    'accepted': 'принята',
    'rejected': 'отклонена',
    'model.report.lead': 'В обучение добавлен фишинг, впервые замеченный до {cut}; кандидат проверен на фишинге, замеченном начиная с {from}, на котором не обучалась ни одна из моделей, и на тестовой части корпуса. Сравнение с моделью {cur}.',
    'Measure': 'Показатель',
    'Change, pp': 'Изменение, п.п.',
    'Check': 'Проверка',
    'Fresh phishing detected': 'Обнаружено свежего фишинга',
    '… on domains never seen in training': '… на доменах, которых не было в обучении',
    'Test split: accuracy': 'Тестовая выборка: точность',
    'Test split: phishing detected': 'Тестовая выборка: обнаружено фишинга',
    'Test split: false positives': 'Тестовая выборка: ложные срабатывания',
    'Counterfactual Flip Rate': 'Counterfactual Flip Rate',
    'False alarms on links from real pages': 'Ложные тревоги на ссылках с реальных страниц',
    'model.gate': 'Кандидат принимается, если обнаруживает не меньше свежего фишинга (допуск 0,5 п.п.), повышает долю ложных срабатываний не больше чем на 0,5 п.п., ложные тревоги на реальных страницах не больше чем на 1 п.п. и сохраняет устойчивость (CFR растёт не больше чем на 2 п.п.). Те же пределы действуют и относительно модели, которая работала до первого дообучения, чтобы небольшие шаги не накапливались за много обновлений. Принятая модель сразу становится действующей; предыдущая сохраняется, и к ней можно вернуться одной кнопкой.',
    'Earlier updates': 'Предыдущие обновления',
    'Fresh phishing': 'Свежий фишинг',
    'False positives': 'Ложные срабатывания',
    'running · {t}': 'выполняется · {t}',
    'finished': 'завершено',
    'stopped with an error': 'остановлено с ошибкой',
    'model.confirm': 'Запустить дообучение? Оно занимает около получаса и сильно нагружает процессор.',
    # shared-hosting caution (deployment display policy)
    "Uncertain": "Не определено",
    "Caution: shared hosting": "Осторожно: общий хостинг",
    "Caution only": "Только «осторожно»",
    "Shared hosting: the address alone is not enough": "Общий хостинг: одного адреса недостаточно",
    "Anyone can publish a page on this platform, so the address cannot tell a personal project from a phishing page. The link is marked with caution instead of an alarm: check the page before entering a password or payment details.": "На этой платформе страницу может опубликовать кто угодно, поэтому по адресу нельзя отличить личный проект от фишинговой страницы. Ссылка помечена как «осторожно», а не как угроза: проверьте страницу, прежде чем вводить пароль или платёжные данные.",
    "api.verdicts": "«verdict» принимает значения \"Phishing\", \"Legitimate\" или \"Uncertain\". \"Uncertain\" (risk_key \"caution\") означает среднюю оценку на общем хостинге (github.io, vercel.app, blogspot.com и т. п.) для адреса без признаков бренда: там по одному URL нельзя отличить личный проект от фишинговой страницы. Адреса высокого риска на этих платформах по-прежнему получают \"Phishing\". Порог решения и это правило задаются в models/settings.json.",
    # ---------------------------------------------------------------- new layout (sidebar, theme)
    "nav.check": "Проверка",
    "nav.research": "Исследование",
    "nav.system": "Система",
    "Sections": "Разделы",
    "Switch light / dark theme": "Светлая / тёмная тема",
    # ---------------------------------------------------------------- analyzer start page, sidebar status
    "How it works": "Как это работает",
    "step.parse.t": "Разбор адреса",
    "step.parse.d": "Адрес делится на схему, поддомены, зарегистрированный домен, публичный суффикс по списку PSL, путь и параметры.",
    "step.models.t": "Две модели",
    "step.models.d": "LightGBM оценивает 80 структурных признаков, логистическая регрессия читает символьные n-граммы, метамодель объединяет обе оценки.",
    "step.alarms.t": "Контроль ложных тревог",
    "step.alarms.d": "Слой репутации доменов и отдельное правило для общих хостингов снижают число ложных срабатываний на известных сайтах.",
    "Recent checks": "Последние проверки",
    "All history": "Вся история",
    "Your recent checks will appear here.": "Здесь появятся ваши последние проверки.",
    "Model details": "Подробнее о модели",
    "Checks in history": "Проверок в истории",
    "Phishing found": "Найдено фишинга",
    "Reputation layer on": "Слой репутации включён",
    "Reputation layer off": "Слой репутации выключен",
    "Decision threshold": "Порог решения",
    "Model loaded": "Модель загружена",
}
