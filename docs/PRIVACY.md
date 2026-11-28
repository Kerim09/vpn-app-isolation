# Конфиденциальность / Privacy

В текущем Linux-аудите нет подтверждённых адресатов необязательной телеметрии. Сбор DNS или истории использования по умолчанию не ведётся. Для будущего правила обязательны адрес, категория, версия приложения, дата, источник, основание, проверка основных функций и статус. Требуются индивидуальное включение, отключение, обновление и восстановление правил внутри песочницы.

DNS filtering cannot distinguish encrypted application events on shared endpoints. DoH, DoT, direct IP, QUIC and shared CDNs require separate evaluation. No TLS interception or custom root certificate is part of this design. Raw observations from synthetic test accounts belong in private local storage. Restricting access to the underlying data precedes filtering transmissions.
