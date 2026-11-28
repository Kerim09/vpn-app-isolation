# Границы защиты / Threat model

Network-only trusts the desktop session, kernel, NetworkManager, UFW and the enrolled user. It routes packets from the managed namespace through positively identified physical interfaces. A filesystem socket can relay traffic on behalf of its client. The router, including Keenetic, may itself use a VPN. Manual launches and other users of the same account are outside this guarantee.

Строгий профиль должен рассматривать недоверенными основной процесс, Qt WebEngine, загруженную страницу, дочерние процессы и обновления. Секреты браузера, ключи, парольные хранилища, документы, устройства и управляющие сокеты должны отсутствовать в доступном дереве. Унаследованные дескрипторы и соединения посредников требуют отдельной проверки. Общий X11, неограниченные Wayland globals, порталы открытия URI и медиасервер могут предоставить больше прав, чем предполагает интерфейс.

Offline pilot trusts Linux, libseccomp, Bubblewrap, the launcher and the distribution runtime. The application can read its own state and supplied files, measure timing and CPU characteristics, consume resources and modify its own data. A same-account process outside the sandbox or a privileged administrator can alter user data. Kernel, compositor, trusted broker and browser vulnerabilities remain relevant. A separate VM can strengthen the boundary for high-risk workloads.

Каждая новая версия MAX требует сверки пакета, desktop activation, дочерних процессов, обращений к службам, медиасоединений и сетевых назначений. Приёмка включает искусственные данные, проверку принадлежности namespace и cgroup и фактического прекращения захвата после отзыва.
