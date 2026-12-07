/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.commons.beanutils.bugs;

import java.beans.PropertyDescriptor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import junit.framework.TestCase;

import org.apache.commons.beanutils.AlphaBean;
import org.apache.commons.beanutils.BeanUtilsBean;
import org.apache.commons.beanutils.PropertyUtilsBean;
import org.apache.commons.beanutils.SuppressPropertiesBeanIntrospector;
import org.apache.commons.beanutils.WrapDynaBean;

/**
 * Fix CVE: https://nvd.nist.gov/vuln/detail/CVE-2014-0114 (CVE-2019-10086).
 * <p>
 * Access to the {@code class} property on any bean exposes the bean's
 * {@code ClassLoader}, which can be used to manipulate server configuration
 * and achieve remote code execution. The {@code class} property is therefore
 * suppressed by default.
 * </p>
 *
 * @version $Id$
 * @see <a href="https://issues.apache.org/jira/browse/BEANUTILS-520">https://issues.apache.org/jira/browse/BEANUTILS-520</a>
 */
public class Jira520TestCase extends TestCase {

    /** The nested property path used to reach and manipulate the class loader. */
    private static final String CLASS_LOADER_EXPLOIT =
            "class.classLoader.defaultAssertionStatus";

    /**
     * By default opt-in to security that does not allow access to "class".
     */
    public void testSuppressClassPropertyByDefault() throws Exception {
        final BeanUtilsBean bub = new BeanUtilsBean();
        final AlphaBean bean = new AlphaBean();
        try {
            bub.getProperty(bean, "class");
            fail("Could access class property!");
        } catch (final NoSuchMethodException ex) {
            // ok
        }
    }

    /**
     * Allow opt-out to make your app less secure but allow access to "class".
     */
    public void testAllowAccessToClassProperty() throws Exception {
        final BeanUtilsBean bub = new BeanUtilsBean();
        bub.getPropertyUtils().removeBeanIntrospector(SuppressPropertiesBeanIntrospector.SUPPRESS_CLASS);
        final AlphaBean bean = new AlphaBean();
        final String result = bub.getProperty(bean, "class");
        assertEquals("Class property should have been accessed",
                "class org.apache.commons.beanutils.AlphaBean", result);
    }

    /**
     * The 'class' property descriptor must not be returned by default.
     */
    public void testClassPropertyDescriptorSuppressedByDefault() {
        final PropertyUtilsBean pub = new PropertyUtilsBean();
        final PropertyDescriptor[] descriptors =
                pub.getPropertyDescriptors(new Object().getClass());
        for (final PropertyDescriptor descriptor : descriptors) {
            assertFalse("'class' property must be suppressed",
                    "class".equals(descriptor.getName()));
        }
        final PropertyDescriptor[] alphaDescriptors =
                pub.getPropertyDescriptors(AlphaBean.class);
        for (final PropertyDescriptor descriptor : alphaDescriptors) {
            assertFalse("'class' property must be suppressed",
                    "class".equals(descriptor.getName()));
        }
    }

    /**
     * Reading the 'class' property must be blocked by default.
     */
    public void testClassPropertyNotReadableByDefault() {
        final BeanUtilsBean bub = new BeanUtilsBean();
        final Object bean = new Object();
        try {
            bub.getProperty(bean, "class");
            fail("Access to 'class' property should have been blocked by default");
        } catch (final NoSuchMethodException ex) {
            // expected - the 'class' property is suppressed
        } catch (final Exception ex) {
            fail("Expected NoSuchMethodException but got: " + ex);
        }
    }

    /**
     * Populating a bean from a map containing a 'class' key must silently ignore
     * that key rather than allowing ClassLoader manipulation.
     */
    public void testPopulateIgnoresClassProperty() {
        final BeanUtilsBean bub = new BeanUtilsBean();
        final Map<String, Object> props = new HashMap<String, Object>();
        props.put("class", "java.lang.Runtime");
        final Object bean = new Object();
        try {
            bub.populate(bean, props);
            // no exception expected - 'class' is simply skipped
        } catch (final Exception ex) {
            fail("populate() should silently skip 'class', but threw: " + ex);
        }
    }

    /**
     * The class loader must not be reachable through a nested property path.
     */
    public void testClassLoaderNotReachableThroughNestedProperty() throws Exception {
        final PropertyUtilsBean pub = new PropertyUtilsBean();
        try {
            pub.getNestedProperty(new AlphaBean(), "class.classLoader");
            fail("Could access the class loader through the class property!");
        } catch (final NoSuchMethodException ex) {
            // ok
        }
        final BeanUtilsBean bub = new BeanUtilsBean();
        try {
            bub.getNestedProperty(new AlphaBean(), "class.classLoader");
            fail("Could access the class loader through the class property!");
        } catch (final NoSuchMethodException ex) {
            // ok
        }
    }

    /**
     * Populating a bean (e.g. from HTTP request parameters) with a nested
     * 'class.classLoader.*' key must not manipulate the bean's class loader.
     */
    public void testPopulateCannotManipulateClassLoader() throws Exception {
        final RecordingClassLoader loader = new RecordingClassLoader();
        final Object bean = createBean(loader);
        final Map<String, Object> props = new HashMap<String, Object>();
        props.put(CLASS_LOADER_EXPLOIT, "true");

        new BeanUtilsBean().populate(bean, props);
        assertFalse("Class loader was manipulated via populate()", loader.isInvoked());
    }

    /**
     * Setting or copying a nested 'class.classLoader.*' property must not
     * manipulate the bean's class loader.
     */
    public void testSetPropertyCannotManipulateClassLoader() throws Exception {
        final RecordingClassLoader loader = new RecordingClassLoader();
        final Object bean = createBean(loader);
        final BeanUtilsBean bub = new BeanUtilsBean();

        bub.setProperty(bean, CLASS_LOADER_EXPLOIT, "true");
        assertFalse("Class loader was manipulated via setProperty()", loader.isInvoked());

        bub.copyProperty(bean, CLASS_LOADER_EXPLOIT, "true");
        assertFalse("Class loader was manipulated via copyProperty()", loader.isInvoked());

        try {
            new PropertyUtilsBean().setNestedProperty(bean, CLASS_LOADER_EXPLOIT, Boolean.TRUE);
            fail("Could set a property of the class loader through the class property!");
        } catch (final NoSuchMethodException ex) {
            // ok
        }
        assertFalse("Class loader was manipulated via setNestedProperty()", loader.isInvoked());
    }

    /**
     * The 'class' property must not be exposed by describe().
     */
    public void testDescribeDoesNotExposeClassProperty() throws Exception {
        final Map<String, String> result = new BeanUtilsBean().describe(new AlphaBean("test"));
        assertFalse("describe() exposes the class property", result.containsKey("class"));
        assertEquals("Wrong name", "test", result.get("name"));
    }

    /**
     * The 'class' property must not be accessible through a {@code WrapDynaBean}.
     */
    public void testWrapDynaBeanCannotAccessClassProperty() {
        final WrapDynaBean dynaBean = new WrapDynaBean(new AlphaBean());
        try {
            dynaBean.get("class");
            fail("Could access class property via WrapDynaBean!");
        } catch (final IllegalArgumentException ex) {
            // ok
        }
    }

    /**
     * Creates a bean whose class is defined by the given class loader.
     *
     * @param loader the class loader
     * @return the bean
     */
    private static Object createBean(final ClassLoader loader) {
        final Object bean = Proxy.newProxyInstance(loader, new Class<?>[] { Runnable.class },
                new InvocationHandler() {
                    public Object invoke(final Object proxy, final Method method, final Object[] args) {
                        if ("equals".equals(method.getName())) {
                            return Boolean.valueOf(proxy == args[0]);
                        }
                        if ("hashCode".equals(method.getName())) {
                            return Integer.valueOf(System.identityHashCode(proxy));
                        }
                        if ("toString".equals(method.getName())) {
                            return "Jira520Bean";
                        }
                        return null;
                    }
                });
        assertSame("Wrong class loader", loader, bean.getClass().getClassLoader());
        return bean;
    }

    /**
     * A class loader which records whether its properties were manipulated.
     */
    public static class RecordingClassLoader extends ClassLoader {
        /** Flag whether a setter was invoked. */
        private boolean invoked;

        /**
         * Creates a new instance of {@code RecordingClassLoader}.
         */
        public RecordingClassLoader() {
            super(Jira520TestCase.class.getClassLoader());
        }

        @Override
        public void setDefaultAssertionStatus(final boolean enabled) {
            invoked = true;
        }

        /**
         * Returns a flag whether a setter of this class loader was invoked.
         *
         * @return the invoked flag
         */
        public boolean isInvoked() {
            return invoked;
        }
    }
}
