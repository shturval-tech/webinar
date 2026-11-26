ANSIBLE: ПОДГОТОВКА ОС ДЛЯ ОБРАЗА И УЗЛА KUBERNETES

Основные профили: RHEL 9, Rocky Linux 9, AlmaLinux 9, systemd и cgroup v2.
Краткие адаптеры: Debian 12 и Ubuntu 24.04.
Другие RPM- или DEB-системы не допускаются автоматически по сходству пакетов.
Один рецепт применяется к чистой установленной ОС на ВМ или bare metal.

ГРАНИЦЫ КОМПЛЕКТА
Playbook настраивают установленную ОС. ISO/Kickstart, Packer, API гипервизора
и развёртывание тестового Kubernetes подключаются как отдельные этапы pipeline.
Комплект не является полным CIS-профилем. Он задаёт проверяемый baseline.
Runtime, kubelet и kubeadm устанавливает выбранный bootstrap-процесс.
join-worker.yml подключает тестового worker, когда эти компоненты уже установлены.
Для существующего узла кластера prepare/audit/seal не предназначены.

СОСТАВ
preflight.yml     отдельная проверка исходной ВМ
configure-os.yml  os_preflight, os_profile, os_base, k8s_prereqs, optional os_vmware_guest
apply-security.yml  os_profile, os_hardening, os_audit
prepare.yml       configure-os.yml и apply-security.yml одним запуском
audit.yml         проверка конфигурации и os_cve
seal.yml          повторный аудит, CVE, os_seal и выключение build-ВМ
verify-clone.yml  аудит двух новых клонов и проверка уникальности
verify-identity.yml  проверка hostname, machine-id и host keys на демо-ВМ
join-worker.yml   k8s_join_worker, подключение подготовленных тестовых workers
prune-image-kernel.yml  удаление явно выбранного старого ядра на отдельной Rocky 9 ВМ

os_preflight     IP, SSH fingerprint, DNS и доступные репозитории Rocky
os_profile       точная проверка ОС и выбор RPM/DEB-параметров
os_base          пакеты, обновления, NTP, журналы
k8s_prereqs      cgroup v2, отключение swap, модули, IP forwarding
os_hardening     SSH по ключам, auditd, выбранный режим SELinux на RPM
os_vmware_guest  open-vm-tools и cloud-init, если os_prepare_vmware_guest=true
os_audit         фактические параметры SSH, NTP, swap, forwarding, auditd, SELinux
os_clone_identity сравнивает hostname, machine-id и SSH host keys между машинами
os_cve           Trivy rootfs для OS-пакетов и проверка полноты/свежести отчёта
os_seal          очистка cloud-init образа перед захватом
k8s_join_worker  kubeadm join без сохранения токена в образе или логе Ansible
os_kernel_prune  удаляет только RPM заданного старого ядра на одноразовом кандидате

ПОДГОТОВКА УПРАВЛЯЮЩЕЙ МАШИНЫ
Нужен Linux/WSL и Python, совместимый с выбранным ansible-core.
Запускайте команды из корня распакованного каталога:

  python3 -m venv .venv
  . .venv/bin/activate
  python -m pip install -r requirements.txt
  export ANSIBLE_CONFIG="$PWD/ansible.cfg"

Диапазон версии в requirements.txt предназначен для совместимости примера.
В рабочем CI закрепите конкретную проверенную версию и зависимости.
Все роли используют ansible.builtin, внешние коллекции не требуются.

ПЕРЕД ПЕРВЫМ ЗАПУСКОМ
1. Установите минимальную ОС. Создайте imageadmin с sudo и публичным SSH-ключом.
   Проверьте вход по этому ключу и sudo до отключения парольного входа.
2. Замените TEST-NET адреса 192.0.2.x в inventory/hosts.yml и путь к приватному ключу.
   Занесите проверенные host keys в known_hosts. Host-key checking не отключён.
   os_preflight_expected_ipv4 задаёт ожидаемый IPv4 на госте.
3. Укажите действующие NTP-серверы или пулы в inventory/group_vars/all.yml.
4. Укажите доверенные источники пакетов. os_preflight проверяет, что требуемые
   репозитории Rocky включены. Для именованных зеркал укажите их ID в
   os_rocky_required_repo_ids, а имена для DNS-проверки в os_preflight_dns_hosts.
   Для RHEL нужны доступные подписанные репозитории/подписка.
   Чтобы повторить сборку, используйте согласованный snapshot зеркала пакетов.
5. Обновления разрешены. Если пакеты меняются, build-машина перезагружается.
   os_allow_reboot=false остановит продолжение после обновления до перезагрузки.
6. Проверьте требования CNI к br_netfilter и задайте k8s_bridge_filter.
   Firewall, DNS и адресацию роли не переписывают: их профиль зависит от сети.
   Сохраните необходимые правила firewall для API, kubelet, CNI и CSI.

ЗАПУСК НАСТРОЙКИ
  ansible-playbook -i inventory/local.yml preflight.yml --limit rocky-webinar
  ansible-playbook -i inventory/local.yml configure-os.yml --limit rocky-webinar -e os_update_packages=false
  ansible-playbook -i inventory/local.yml apply-security.yml --limit rocky-webinar -e @inventory/profiles/rocky-demo-hardening.yml

Для полного запуска выполните prepare.yml. В эфире настройку ОС и профиль ИБ
запускают отдельно. При использовании примера inventory/hosts.yml выберите
реальный хост, который соответствует имени в --limit.

recover-профиль для Rocky 9.5 x86_64 включается явным параметром:
  ansible-playbook prepare.yml --limit rpm-build -e @inventory/profiles/rocky-9.5-vault.yml
Если стандартный rocky.repo отсутствует по данным RPM, роль восстановит
точную установленную версию rocky-repos из указанного HTTPS Vault с GPG-проверкой.
Исправные или намеренно изменённые настройки репозиториев не перезаписываются.

При настроенном sudo без пароля --ask-become-pass не нужен.
Не используйте --check как доказательство успешного provisioning: часть проверок
зависит от уже установленных пакетов и работающих служб. Для демо нужен реальный прогон.
В шаблон не добавляйте cluster credentials, join token, kubelet identity или PKI.

CVE
Установите проверенный Trivy Linux executable по пути trivy_binary ИЛИ задайте
trivy_archive_url (HTTPS .tar.gz) и trivy_archive_sha256 (64 hex-символа).
Роль загружает только указанный архив, проверяет SHA256 и извлекает trivy.
Для существующего бинарника происхождение и версию проверяет владелец среды.
Сканер должен поддерживать используемые флаги rootfs из актуальной документации.
Фактическая версия сохраняется в scanner.txt.

  ansible-playbook audit.yml --limit rpm-build --ask-become-pass

Полные cve.json, db-metadata.json, scanner.txt и configuration.json копируются
на управляющую машину в artifacts/<inventory_hostname>/ до проверки CVE-порога.
Краткое решение по порогу пишется отдельным файлом policy.json и выводится в Ansible.
Порог примера: HIGH и CRITICAL блокируют выпуск, включая CVE без исправления.
На репетиции все HIGH относились к старому установленному ядру Rocky 9.5.
Для ветки PASS создайте отдельного кандидата в image_remediation и проверьте,
что он загружен с нового ядра, выбранного в bootloader по умолчанию.
prune-image-kernel.yml принимает os_retired_kernel_release и os_kernel_prune_confirm.
Сначала запустите --check и проверьте ровно список старых RPM, затем примените
на отдельной ВМ и повторите audit.yml с тем же порогом.
Также блокируются неизвестная/несовпадающая ОС, EOL, отсутствие OS-пакетов,
недостоверная дата базы и база старше trivy_max_db_age_hours (по умолчанию 48 часов).
Ошибка Trivy останавливает playbook. Локальная .trivyignore не подхватывается.
Это проверка OS-пакетов. Собственные бинарники и приложения проверяйте отдельно.
Backport исправления оценивается по данным поставщика дистрибутива.
В закрытой среде задайте внутренний trivy_db_repository и репозиторий сканера.
Внешний доступ нужен только к источникам, указанным вашей конфигурацией.

HARDENING И ОСОБЕННОСТИ ШТУРВАЛА
На RPM по умолчанию SELinux enforcing. Отключённый SELinux требует штатного
включения и перезагрузки до запуска этого профиля. AppArmor на DEB не меняется.
Для более полного baseline подключите согласованный OpenSCAP/XCCDF-профиль,
SCAP-контент именно вашей ОС, аудит firewall и проверку правил sudo.
sshd -T проверяет общую конфигурацию. При использовании Match отдельно проверяйте
sshd -T -C user=...,host=...,addr=... для всех нужных контекстов доступа.

Документация Штурвала 2.15 требует SELinux disabled/permissive, что отличается
от общего профиля. Для согласованного исключения можно задать:
  security_selinux_state: permissive
  security_exception_reason: 'Согласованное исключение для Штурвала 2.15, ссылка на решение ИБ'
stc выполняется до финального аудита и сохранения образа. Не запускайте общий
os_seal поверх stc без проверки требований платформы и провайдера.

СОЗДАНИЕ ШАБЛОНА
seal.yml предназначен только для образа с cloud-init. На прямом bare metal он не нужен.
Проверьте datasource: после очистки новый клон должен получить сеть и ключ доступа.
В VMware включите os_prepare_vmware_guest=true для установки guest tools и cloud-init.
Для VMware GuestInfo передайте каждому клону собственные instance-id, hostname и ключ доступа.
До выключения проверьте на отдельном клоне доставку данных в vSphere.
Для GuestInfo задайте instance-id и local-hostname в guestinfo.metadata, а
учётку с ssh_authorized_keys и lock_passwd: true в guestinfo.userdata.
Вставляйте только публичный ключ доступа, предназначенный для клона.
На исходной ВМ убедитесь, что cloud-init отработал до состояния done.
Задайте os_build_ssh_public_key, содержащий временный публичный ключ сборки.
В authorized_keys сборочной учётки должен остаться только этот ключ без опций.
Если есть ещё ключи или файл authorized_keys2, роль остановится до очистки.
Отдельно проверьте другие учётки, нестандартные пути AuthorizedKeysFile и внешние
источники ключей, если они настроены. Оставьте проверенный ключ сборки до запуска роли.
Роль очищает cloud-init, старый seed, machine-id и SSH host keys. Затем удаляет
authorized_keys сборочной учётки, заменяет временный хэш пароля маркером блокировки
и назначает выключение через минуту. Сначала повторяются проверки конфигурации и CVE.

  ansible-playbook seal.yml --limit rpm-build --ask-become-pass \
    -e os_seal_confirm=true -e os_cloud_init_first_boot_confirmed=true

Дождитесь состояния Powered Off в гипервизоре, затем создайте шаблон или экспортируйте диск.
Не загружайте исходную ВМ до захвата: первый запуск заново создаёт идентификаторы.
Очистка ориентирована на минимальную build-ВМ. Организационные секреты и нестандартные
build-артефакты проверьте отдельно. После сбоя на стадии очистки пересоберите кандидат.

ПРОВЕРКА НОВЫХ МАШИН
Создайте два клона кандидата. Задайте их адреса в image_test и обеспечьте доступ
через новые ключи первого запуска. Сверьте новые host keys и обновите known_hosts.

  ansible-playbook verify-clone.yml --ask-become-pass

Проверяются уникальные machine-id/hostname/SSH host keys и повторяется аудит конфигурации/CVE.
Затем bootstrap-процесс устанавливает совместимые runtime, kubelet и kubeadm.
Согласуйте cgroup driver, CNI, registry, firewall и версии компонентов.
Передайте k8s_api_endpoint, k8s_join_token и k8s_ca_hash через Ansible Vault либо
секреты CI; не помещайте значения в Git или общедоступную командную строку.

  ansible-playbook join-worker.yml --extra-vars @join-secrets.yml --ask-vault-pass

Файл join-secrets.yml в этом примере должен быть зашифрован Ansible Vault.
Со стороны тестового кластера дождитесь Ready и выполните smoke test:
  kubectl wait --for=condition=Ready node/<test-node> --timeout=180s
  Проверочный Pod: image pull, DNS, сеть, том через выбранный CSI.
Отчёты сохраняйте рядом с версией образа. После теста удаляйте тестовые узлы штатно.

ПОРЯДОК CI
install -> prepare.yml -> audit.yml -> seal.yml -> capture -> verify-clone.yml
-> bootstrap / join-worker.yml -> Node Ready + Pod smoke test -> publish
Создание ВМ, capture, развёртывание клонов и publish выполняются API выбранного провайдера.
При прямой установке bare metal пропускаются seal/capture, сохраняется версия рецепта.

ПРОВЕРКА КОДА
  python3 -m unittest discover -s tests -v
  ansible-playbook prepare.yml --syntax-check
  ansible-playbook audit.yml --syntax-check
  ansible-playbook seal.yml --syntax-check
  ansible-playbook verify-clone.yml --syntax-check
  ansible-playbook join-worker.yml --syntax-check
  ansible-playbook prune-image-kernel.yml --syntax-check

Синтаксис десяти playbook проверен штатным ansible-core 2.20.1 из Ubuntu WSL.
Прошли 11 тестов CVE policy. Preflight, настройка ОС, применение профиля ИБ
и проверка идентичности выполнены отдельными командами на обеих демо-ВМ.
Python-helper проверен на совместимый с Python 3.9 синтаксис.
Provisioning проверен на Rocky Linux под VMware. Первый прогон обновил Rocky
с 9.5 до 9.9, после перезагрузки применил настройки и прошёл проверку конфигурации.
Повторный прогон с VMware-ролью добавил cloud-init, остальные настройки уже совпадали.
На двух VMware ВМ подтверждены отказ и допуск по одинаковому порогу и одной базе
Trivy. Исходная ВМ сохранила четыре RPM старого ядра, отдельный кандидат прошёл
после их удаления ролью os_kernel_prune. Решения находятся в policy.json.
Запечатывание проверено локально до необратимых действий. Запуск клонов в vSphere
и присоединение к Kubernetes не проверялись.

ИСТОЧНИКИ
https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_reuse_roles.html
https://kubernetes.io/docs/setup/production-environment/container-runtimes/
https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/install-kubeadm/
https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_rootfs/
https://trivy.dev/docs/latest/coverage/os/
https://docs.cloud-init.io/en/latest/reference/cli.html
https://docs.shturval.tech/2.15/ru/platform-admin/providers/template/
