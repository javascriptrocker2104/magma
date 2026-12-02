%define _unpackaged_files_terminate_build 1

Name:           magma-demo
Version:        1.0
Release:        alt1
Summary:        GOST R 34.12-2015 Magma block cipher
Summary(ru_RU.UTF-8): Реализация алгоритма блочного шифрования «Магма»
License:        MIT
Group:          Development
URL:            https://magma-demo
Source0:        magma.c
BuildRequires:  gcc
BuildRequires:  glibc-devel

%global __arch_install_post %{nil}

%description
An implementation of the Magma block cipher (GOST R 34.12-2015)
with precomputed T-tables and ECB mode demonstration.

%description -l ru_RU.UTF-8
Реализация алгоритма блочного шифрования «Магма»
(ГОСТ Р 34.12-2015) с предвычисленными таблицами T и демонстрацией
режима простой замены (ECB).

%prep
# Для одного исходного файла подготовка не требуется
%setup -q -c -T

%build
gcc %optflags -O2 %SOURCE0 -o %name

%install
# Создание каталога и установка бинарного файла
mkdir -p %buildroot%_bindir
install -m 0755 %name %buildroot%_bindir/%name

%files
%_bindir/%name

%changelog
* Wed Dec 02 2026 Shipakin Maxim  <shipackin.maxim2@yandex.ru> 1.0-alt1
- new version

* Tue Dec 01 2026 Bespalova Anna <anna_b03@mail.ru> 1.0-alt1
- Initial build of Magma cipher demo
