export interface JavaMethod {
  name: string;
  returnType: string;
  argumentTypes: string[];
  isStatic: boolean;
}
export interface JavaField {
  name: string;
  type: string;
  isStatic: boolean;
}
export interface JavaConstant {
  name: string;
  type: string;
  value: string;
}
export interface JavaAnnotationInfo {
  method: string;
  annotations: string[];
}
export interface JavaClassConstants {
  staticConstants: JavaConstant[];
  annotations: JavaAnnotationInfo[];
  innerClasses: string[];
}
export interface JavaClassDetail {
  name: string;
  superClass: string | null;
  interfaces: string[];
  methods: JavaMethod[];
  ownMethods: string[];
  fields: JavaField[];
}
export declare function list(): string[];
export declare function inspect(name: string): JavaClassDetail;
export declare function constants(name: string): JavaClassConstants;
